#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

RUN_DIR="$(mktemp -d "${TMPDIR:-/tmp}/kira-supervisor-live-demo.XXXXXX")"
INIT_SOCK="$RUN_DIR/kira-init.sock"
AI_SOCK="$RUN_DIR/kira-ai.sock"
HTTP_PORT="${KIRA_SUPERVISOR_HTTP_PORT:-18777}"
INIT_LOG="$RUN_DIR/kira-init.log"

INIT_PID=""

cleanup() {
    if [[ -n "$INIT_PID" ]] && kill -0 "$INIT_PID" 2>/dev/null; then
        kill -TERM "$INIT_PID" 2>/dev/null || true
        for _ in $(seq 1 30); do
            if ! kill -0 "$INIT_PID" 2>/dev/null; then
                break
            fi
            sleep 0.1
        done
        if kill -0 "$INIT_PID" 2>/dev/null; then
            kill -KILL "$INIT_PID" 2>/dev/null || true
        fi
        wait "$INIT_PID" 2>/dev/null || true
    fi
    rm -f "$INIT_SOCK" "$AI_SOCK"
    if [[ -n "$RUN_DIR" && -d "$RUN_DIR" ]]; then
        rm -rf "$RUN_DIR"
    fi
}
trap cleanup EXIT INT TERM

require_exec() {
    local path="$1"
    if [[ ! -x "$path" ]]; then
        echo "Error: required binary not found or not executable: $path" >&2
        exit 1
    fi
}

http_get() {
    local url="$1"
    if command -v curl >/dev/null 2>&1; then
        curl -fsS --max-time 3 "$url"
    elif command -v python3 >/dev/null 2>&1; then
        python3 - "$url" <<'PYEOF'
import sys, urllib.request
with urllib.request.urlopen(sys.argv[1], timeout=3) as resp:
    if resp.status < 200 or resp.status >= 300:
        sys.exit(1)
    sys.stdout.write(resp.read().decode("utf-8", errors="replace"))
PYEOF
    elif command -v node >/dev/null 2>&1; then
        node -e "fetch(process.argv[1]).then(async r => { if (!r.ok) process.exit(1); process.stdout.write(await r.text()); }).catch(() => process.exit(1));" "$url"
    else
        echo "Error: curl, python3, or node is required for HTTP queries" >&2
        exit 1
    fi
}

http_status_with_host() {
    local path="$1"
    local host_header="$2"
    local url="http://127.0.0.1:${HTTP_PORT}${path}"
    if command -v curl >/dev/null 2>&1; then
        curl -sS -o /dev/null -w '%{http_code}' --max-time 3 -H "Host: ${host_header}" "$url"
    elif command -v python3 >/dev/null 2>&1; then
        python3 - "$HTTP_PORT" "$path" "$host_header" <<'PYEOF'
import http.client, sys
conn = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]), timeout=3)
conn.request("GET", sys.argv[2], headers={"Host": sys.argv[3]})
resp = conn.getresponse()
resp.read()
sys.stdout.write(str(resp.status))
conn.close()
PYEOF
    elif command -v node >/dev/null 2>&1; then
        node -e 'const http = require("http"); const req = http.request({ host: "127.0.0.1", port: Number(process.argv[1]), path: process.argv[2], headers: { Host: process.argv[3] } }, res => { process.stdout.write(String(res.statusCode)); res.resume(); }); req.on("error", () => process.exit(1)); req.setTimeout(3000, () => { req.destroy(); process.exit(1); }); req.end();' "$HTTP_PORT" "$path" "$host_header"
    else
        echo "Error: curl, python3, or node is required for HTTP queries" >&2
        exit 1
    fi
}

unix_ipc_query() {
    local sock_path="$1"
    local payload="$2"
    if command -v python3 >/dev/null 2>&1; then
        python3 - "$sock_path" "$payload" <<'PYEOF'
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(3.0)
s.connect(sys.argv[1])
s.sendall((sys.argv[2] + "\n").encode("utf-8"))
chunks = []
while True:
    data = s.recv(4096)
    if not data:
        break
    chunks.append(data)
s.close()
sys.stdout.write(b"".join(chunks).decode("utf-8", errors="replace"))
PYEOF
    elif command -v node >/dev/null 2>&1; then
        node -e 'const net = require("net"); const sock = net.createConnection(process.argv[1], () => { sock.write(process.argv[2] + "\n"); }); let out = ""; sock.setTimeout(3000, () => { sock.destroy(); process.exit(1); }); sock.on("data", c => { out += c.toString("utf8"); }); sock.on("end", () => { process.stdout.write(out); }); sock.on("error", () => process.exit(1));' "$sock_path" "$payload"
    elif command -v socat >/dev/null 2>&1; then
        printf '%s\n' "$payload" | socat -T 3 - "UNIX-CONNECT:${sock_path}"
    else
        echo "Error: python3, node, or socat is required for AF_UNIX IPC queries" >&2
        exit 1
    fi
}

validate_json() {
    local label="$1"
    local payload="$2"
    if command -v python3 >/dev/null 2>&1; then
        if ! python3 - "$payload" <<'PYEOF'
import json, sys
data = json.loads(sys.argv[1])
if not isinstance(data, (dict, list)):
    sys.exit(1)
print(json.dumps(data, indent=2))
PYEOF
        then
            echo "Error: invalid JSON response from $label" >&2
            echo "Raw output: $payload" >&2
            exit 1
        fi
    elif command -v node >/dev/null 2>&1; then
        if ! node -e "const d = JSON.parse(process.argv[1]); if (d === null || typeof d !== 'object') process.exit(1); console.log(JSON.stringify(d, null, 2));" "$payload"; then
            echo "Error: invalid JSON response from $label" >&2
            echo "Raw output: $payload" >&2
            exit 1
        fi
    else
        echo "$payload"
    fi
}

wait_for_socket() {
    local sock_path="$1"
    local label="$2"
    local i
    for i in $(seq 1 100); do
        if [[ -S "$sock_path" ]]; then
            return 0
        fi
        if ! kill -0 "$INIT_PID" 2>/dev/null; then
            echo "Error: kira-init (PID $INIT_PID) exited prematurely while waiting for $label ($sock_path)" >&2
            [[ -f "$INIT_LOG" ]] && cat "$INIT_LOG" >&2
            exit 1
        fi
        sleep 0.1
    done
    echo "Error: timed out waiting for $label socket at $sock_path" >&2
    [[ -f "$INIT_LOG" ]] && cat "$INIT_LOG" >&2
    exit 1
}

wait_for_http_health() {
    local url="http://127.0.0.1:${HTTP_PORT}/api/health"
    local i
    for i in $(seq 1 100); do
        if http_get "$url" >/dev/null 2>&1; then
            return 0
        fi
        if ! kill -0 "$INIT_PID" 2>/dev/null; then
            echo "Error: kira-init (PID $INIT_PID) exited prematurely while waiting for $url" >&2
            [[ -f "$INIT_LOG" ]] && cat "$INIT_LOG" >&2
            exit 1
        fi
        sleep 0.1
    done
    echo "Error: timed out waiting for HTTP health endpoint $url" >&2
    [[ -f "$INIT_LOG" ]] && cat "$INIT_LOG" >&2
    exit 1
}

query_ai_with_retry() {
    local prompt="$1"
    local out=""
    local i
    for i in $(seq 1 80); do
        if [[ -S "$AI_SOCK" ]] && out="$(./build/kira-ctl ai "$AI_SOCK" "$prompt" 2>/dev/null)" && [[ -n "$out" ]]; then
            printf '%s\n' "$out"
            return 0
        fi
        if ! kill -0 "$INIT_PID" 2>/dev/null; then
            echo "Error: kira-init (PID $INIT_PID) exited prematurely during AI query ($prompt)" >&2
            [[ -f "$INIT_LOG" ]] && cat "$INIT_LOG" >&2
            exit 1
        fi
        sleep 0.1
    done
    echo "Error: timed out querying kira-ai-daemon at $AI_SOCK with prompt '$prompt'" >&2
    [[ -f "$INIT_LOG" ]] && cat "$INIT_LOG" >&2
    exit 1
}

require_exec "./build/kira-init"
require_exec "./build/kira-ai"
require_exec "./build/kira-ctl"

echo "==> [1/6] Starting single-PID KiraOS v0.1.0-alpha supervisor (kira-init)"
./build/kira-init --supervise "$INIT_SOCK" --spawn-ai "$AI_SOCK" --spawn-http "$HTTP_PORT" >"$INIT_LOG" 2>&1 &
INIT_PID=$!

wait_for_socket "$INIT_SOCK" "kira-init supervisor"
INIT_SOCK_MODE="$(stat -c '%a' "$INIT_SOCK")"
if [[ "$INIT_SOCK_MODE" != "600" ]]; then
    echo "Error: expected AF_UNIX supervisor socket mode 600, got $INIT_SOCK_MODE ($INIT_SOCK)" >&2
    [[ -f "$INIT_LOG" ]] && cat "$INIT_LOG" >&2
    exit 1
fi
echo "[OK] AF_UNIX supervisor socket mode=0600"

wait_for_socket "$AI_SOCK" "kira-ai-daemon"
wait_for_http_health

echo "    kira-init supervisor PID : $INIT_PID"
echo "    Supervisor IPC socket    : $INIT_SOCK"
echo "    Spawned AI IPC socket    : $AI_SOCK"
echo "    Spawned HTTP health      : http://127.0.0.1:$HTTP_PORT/api/health"

echo "==> [2/6] Querying supervised services via IPC and HTTP"
echo "--- ./build/kira-ctl services \"$INIT_SOCK\""
SERVICES_IPC_JSON="$(./build/kira-ctl services "$INIT_SOCK")"
validate_json "kira-ctl services" "$SERVICES_IPC_JSON"

echo "--- IPC health \"$INIT_SOCK\""
HEALTH_IPC_JSON="$(unix_ipc_query "$INIT_SOCK" "health")"
validate_json "kira-init IPC health" "$HEALTH_IPC_JSON"
if [[ "$HEALTH_IPC_JSON" != *'"ok":true'* ]]; then
    echo "Error: expected '\"ok\":true' in kira-init IPC health response, got: $HEALTH_IPC_JSON" >&2
    [[ -f "$INIT_LOG" ]] && cat "$INIT_LOG" >&2
    exit 1
fi
echo "[OK] kira-init IPC health returned \"ok\":true"

echo "--- GET http://127.0.0.1:$HTTP_PORT/api/services"
SERVICES_HTTP_JSON="$(http_get "http://127.0.0.1:${HTTP_PORT}/api/services")"
validate_json "HTTP GET /api/services" "$SERVICES_HTTP_JSON"

echo "--- Verifying live loopback Host header validation on kira-ctl serve-http"
HOST_OK_IP="$(http_status_with_host "/api/health" "127.0.0.1:${HTTP_PORT}")"
if [[ "$HOST_OK_IP" != "200" ]]; then
    echo "Error: expected HTTP 200 for Host: 127.0.0.1:${HTTP_PORT}, got $HOST_OK_IP" >&2
    [[ -f "$INIT_LOG" ]] && cat "$INIT_LOG" >&2
    exit 1
fi
HOST_OK_LOCALHOST="$(http_status_with_host "/api/health" "localhost:${HTTP_PORT}")"
if [[ "$HOST_OK_LOCALHOST" != "200" ]]; then
    echo "Error: expected HTTP 200 for Host: localhost:${HTTP_PORT}, got $HOST_OK_LOCALHOST" >&2
    [[ -f "$INIT_LOG" ]] && cat "$INIT_LOG" >&2
    exit 1
fi
HOST_BAD_STATUS="$(http_status_with_host "/api/health" "evil.example.com")"
if [[ "$HOST_BAD_STATUS" != "403" && "$HOST_BAD_STATUS" != "400" ]]; then
    echo "Error: expected HTTP 403 or 400 for non-loopback Host: evil.example.com, got $HOST_BAD_STATUS" >&2
    [[ -f "$INIT_LOG" ]] && cat "$INIT_LOG" >&2
    exit 1
fi
echo "[OK] kira-ctl serve-http loopback Host validation (127.0.0.1:${HTTP_PORT}=200, localhost:${HTTP_PORT}=200, evil.example.com=${HOST_BAD_STATUS})"

echo "--- ./build/kira-ctl ai \"$AI_SOCK\" \"JSON:tools\""
AI_TOOLS_JSON="$(./build/kira-ctl ai "$AI_SOCK" "JSON:tools")"
validate_json "kira-ctl ai JSON:tools" "$AI_TOOLS_JSON"

echo "==> [3/6] Live restarting kira-ai-daemon via supervisor and re-querying AI status"
echo "--- ./build/kira-ctl service-restart \"$INIT_SOCK\" kira-ai-daemon"
RESTART_OUT="$(./build/kira-ctl service-restart "$INIT_SOCK" kira-ai-daemon)"
echo "$RESTART_OUT"

wait_for_socket "$AI_SOCK" "restarted kira-ai-daemon"
echo "--- ./build/kira-ctl ai \"$AI_SOCK\" \"JSON:status\" (post-restart)"
AI_STATUS_JSON="$(query_ai_with_retry "JSON:status")"
validate_json "kira-ctl ai JSON:status (post-restart)" "$AI_STATUS_JSON"

echo "==> [4/6] Live stopping and starting kira-ai-daemon via supervisor and re-querying AI status"
echo "--- ./build/kira-ctl service-stop \"$INIT_SOCK\" kira-ai-daemon"
STOP_OUT="$(./build/kira-ctl service-stop "$INIT_SOCK" kira-ai-daemon)"
validate_json "kira-ctl service-stop" "$STOP_OUT"
if [[ "$STOP_OUT" != *'"ok":true'* ]]; then
    echo "Error: expected '\"ok\":true' in kira-ctl service-stop response, got: $STOP_OUT" >&2
    [[ -f "$INIT_LOG" ]] && cat "$INIT_LOG" >&2
    exit 1
fi
echo "[OK] kira-ctl service-stop kira-ai-daemon returned \"ok\":true"

sleep 0.2

echo "--- ./build/kira-ctl service-start \"$INIT_SOCK\" kira-ai-daemon"
START_OUT="$(./build/kira-ctl service-start "$INIT_SOCK" kira-ai-daemon)"
validate_json "kira-ctl service-start" "$START_OUT"
if [[ "$START_OUT" != *'"ok":true'* ]]; then
    echo "Error: expected '\"ok\":true' in kira-ctl service-start response, got: $START_OUT" >&2
    [[ -f "$INIT_LOG" ]] && cat "$INIT_LOG" >&2
    exit 1
fi
echo "[OK] kira-ctl service-start kira-ai-daemon returned \"ok\":true"

wait_for_socket "$AI_SOCK" "started kira-ai-daemon"
echo "--- ./build/kira-ctl ai \"$AI_SOCK\" \"JSON:status\" (post-start)"
AI_STATUS_POST_START_JSON="$(query_ai_with_retry "JSON:status")"
validate_json "kira-ctl ai JSON:status (post-start)" "$AI_STATUS_POST_START_JSON"
echo "[OK] kira-ctl ai JSON:status succeeded after service-stop and service-start"

echo "==> [5/6] Sending SIGTERM to single supervisor PID ($INIT_PID) and awaiting clean shutdown"
if ! kill -0 "$INIT_PID" 2>/dev/null; then
    echo "Error: kira-init (PID $INIT_PID) was not running before SIGTERM" >&2
    exit 1
fi

kill -TERM "$INIT_PID"
SHUTDOWN_OK=0
for _ in $(seq 1 100); do
    if ! kill -0 "$INIT_PID" 2>/dev/null; then
        SHUTDOWN_OK=1
        break
    fi
    sleep 0.1
done

if [[ "$SHUTDOWN_OK" -ne 1 ]]; then
    echo "Error: kira-init (PID $INIT_PID) did not shut down cleanly within 10s after SIGTERM" >&2
    [[ -f "$INIT_LOG" ]] && cat "$INIT_LOG" >&2
    exit 1
fi

WAIT_RC=0
wait "$INIT_PID" || WAIT_RC=$?
INIT_PID=""

if [[ "$WAIT_RC" -ne 0 && "$WAIT_RC" -ne 143 ]]; then
    echo "Error: kira-init exited with unexpected status $WAIT_RC after SIGTERM" >&2
    [[ -f "$INIT_LOG" ]] && cat "$INIT_LOG" >&2
    exit 1
fi

echo "==> [6/6] Asserting UNIX domain socket cleanup"
if [[ -e "$INIT_SOCK" || -S "$INIT_SOCK" ]]; then
    echo "Error: supervisor socket was not cleaned up on SIGTERM: $INIT_SOCK" >&2
    exit 1
fi
if [[ -e "$AI_SOCK" || -S "$AI_SOCK" ]]; then
    echo "Error: spawned AI daemon socket was not cleaned up on SIGTERM: $AI_SOCK" >&2
    exit 1
fi

echo "==> PASS: Single-PID kira-init orchestrated AI + HTTP daemons, live-restarted and stopped/started kira-ai-daemon, and shut down cleanly with sockets removed."
