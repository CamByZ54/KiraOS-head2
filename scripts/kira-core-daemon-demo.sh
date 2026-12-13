#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

RUN_DIR="$(mktemp -d "${TMPDIR:-/tmp}/kira-core-daemon-demo.XXXXXX")"
INIT_SOCK="$RUN_DIR/kira-init.sock"
AI_SOCK="$RUN_DIR/kira-ai.sock"
HTTP_PORT="${KIRA_DEMO_HTTP_PORT:-18765}"

INIT_PID=""
AI_PID=""
HTTP_PID=""

cleanup() {
    local pid
    for pid in "$INIT_PID" "$AI_PID" "$HTTP_PID"; do
        if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
            kill -TERM "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
        fi
    done
    rm -f "$INIT_SOCK" "$AI_SOCK"
    if [[ -n "$RUN_DIR" ]] && [[ -d "$RUN_DIR" ]]; then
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

wait_for_socket() {
    local sock_path="$1"
    local pid="$2"
    local name="$3"
    local log_file="$4"
    local i
    for i in $(seq 1 50); do
        if [[ -S "$sock_path" ]]; then
            return 0
        fi
        if ! kill -0 "$pid" 2>/dev/null; then
            echo "Error: $name (PID $pid) exited prematurely before creating $sock_path" >&2
            [[ -f "$log_file" ]] && cat "$log_file" >&2
            exit 1
        fi
        sleep 0.1
    done
    echo "Error: timed out waiting for $name socket $sock_path" >&2
    [[ -f "$log_file" ]] && cat "$log_file" >&2
    exit 1
}

verify_socket_perms() {
    local sock_path="$1"
    local name="$2"
    local perms
    perms="$(stat -c '%a' "$sock_path")"
    if [[ "$perms" != "600" ]]; then
        echo "Error: expected $name socket permissions 600, got $perms ($sock_path)" >&2
        exit 1
    fi
    echo "    verified $name socket mode 0600 ($sock_path)"
}

wait_for_http() {
    local port="$1"
    local pid="$2"
    local log_file="$3"
    local i
    for i in $(seq 1 50); do
        if node -e "fetch('http://127.0.0.1:${port}/api/status').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1));" 2>/dev/null; then
            return 0
        fi
        if ! kill -0 "$pid" 2>/dev/null; then
            echo "Error: kira-ctl serve-http (PID $pid) exited prematurely on port $port" >&2
            [[ -f "$log_file" ]] && cat "$log_file" >&2
            exit 1
        fi
        sleep 0.1
    done
    echo "Error: timed out waiting for HTTP daemon on 127.0.0.1:${port}/api/status" >&2
    [[ -f "$log_file" ]] && cat "$log_file" >&2
    exit 1
}

query_unix_ipc() {
    local sock_path="$1"
    local command="$2"
    node -e '
        const net = require("net");
        const sockPath = process.argv[1];
        const command = process.argv[2];
        const sock = net.createConnection({ path: sockPath }, () => {
            sock.write(command + "\n");
        });
        let data = "";
        sock.setTimeout(3000, () => {
            sock.destroy();
            process.exit(2);
        });
        sock.on("data", chunk => { data += chunk.toString("utf8"); });
        sock.on("end", () => {
            if (!data.trim()) { process.exit(3); }
            process.stdout.write(data);
        });
        sock.on("error", err => {
            console.error(err.message);
            process.exit(4);
        });
    ' "$sock_path" "$command"
}

assert_http_host_status() {
    local port="$1"
    local host_header="$2"
    local expected_status="$3"
    local label="$4"
    local actual_status
    actual_status="$(node -e '
        const net = require("net");
        const port = Number(process.argv[1]);
        const hostHeader = process.argv[2];
        const sock = net.createConnection({ host: "127.0.0.1", port }, () => {
            let req = "GET /api/health HTTP/1.1\r\n";
            if (hostHeader !== "__OMIT__") {
                req += "Host: " + hostHeader + "\r\n";
            }
            req += "Connection: close\r\n\r\n";
            sock.write(req);
        });
        let data = "";
        sock.setTimeout(3000, () => {
            sock.destroy();
            process.exit(2);
        });
        sock.on("data", chunk => { data += chunk.toString("utf8"); });
        sock.on("end", () => {
            const m = data.match(/^HTTP\/1\.[01]\s+(\d{3})\b/);
            if (!m) { process.exit(3); }
            process.stdout.write(m[1]);
        });
        sock.on("error", () => { process.exit(4); });
    ' "$port" "$host_header")" || {
        echo "Error: HTTP Host header check failed to get response for $label" >&2
        exit 1
    }
    if [[ "$actual_status" != "$expected_status" ]]; then
        echo "Error: Host header check ($label) expected HTTP $expected_status, got HTTP $actual_status" >&2
        exit 1
    fi
    echo "    Host check PASS ($label -> HTTP $actual_status)"
}

validate_json() {
    local label="$1"
    local payload="$2"
    if ! node -e "const data = JSON.parse(process.argv[1]); if (data === null || typeof data !== 'object') { process.exit(1); } console.log(JSON.stringify(data, null, 2));" "$payload"; then
        echo "Error: invalid JSON response from $label" >&2
        echo "Raw output: $payload" >&2
        exit 1
    fi
}

stop_daemon_sigterm() {
    local pid="$1"
    local name="$2"
    local i
    if [[ -z "$pid" ]]; then
        return 0
    fi
    if ! kill -0 "$pid" 2>/dev/null; then
        echo "Error: $name (PID $pid) was not running at shutdown time" >&2
        exit 1
    fi
    kill -TERM "$pid"
    for i in $(seq 1 50); do
        if ! kill -0 "$pid" 2>/dev/null; then
            wait "$pid" 2>/dev/null || true
            return 0
        fi
        sleep 0.1
    done
    echo "Error: $name (PID $pid) did not exit cleanly after SIGTERM" >&2
    exit 1
}

require_exec "./build/kira-init"
require_exec "./build/kira-ai"
require_exec "./build/kira-ctl"

if ! command -v node >/dev/null 2>&1; then
    echo "Error: node is required for HTTP queries and JSON validation" >&2
    exit 1
fi

echo "==> [1/4] Starting 3 live KiraOS v0.1.0-alpha core C11 daemons"
./build/kira-init --supervise "$INIT_SOCK" >"$RUN_DIR/kira-init.log" 2>&1 &
INIT_PID=$!

./build/kira-ai --daemon "$AI_SOCK" >"$RUN_DIR/kira-ai.log" 2>&1 &
AI_PID=$!

./build/kira-ctl serve-http "$HTTP_PORT" --init-sock "$INIT_SOCK" >"$RUN_DIR/kira-http.log" 2>&1 &
HTTP_PID=$!

wait_for_socket "$INIT_SOCK" "$INIT_PID" "kira-init" "$RUN_DIR/kira-init.log"
wait_for_socket "$AI_SOCK" "$AI_PID" "kira-ai" "$RUN_DIR/kira-ai.log"
wait_for_http "$HTTP_PORT" "$HTTP_PID" "$RUN_DIR/kira-http.log"
echo "    kira-init (PID $INIT_PID) ready at $INIT_SOCK"
echo "    kira-ai   (PID $AI_PID) ready at $AI_SOCK"
echo "    kira-ctl  (PID $HTTP_PID) ready at http://127.0.0.1:$HTTP_PORT"

verify_socket_perms "$INIT_SOCK" "kira-init"
verify_socket_perms "$AI_SOCK" "kira-ai"

echo "==> [2/4] Querying live daemons, validating JSON payloads and Host header enforcement"
echo "--- kira-ctl services \"$INIT_SOCK\""
SERVICES_JSON="$(./build/kira-ctl services "$INIT_SOCK")"
validate_json "kira-ctl services" "$SERVICES_JSON"

echo "--- kira-init IPC health ($INIT_SOCK)"
INIT_HEALTH_JSON="$(query_unix_ipc "$INIT_SOCK" "health")"
validate_json "kira-init health IPC" "$INIT_HEALTH_JSON"
if ! node -e "const data = JSON.parse(process.argv[1]); if (data.ok !== true) { process.exit(1); }" "$INIT_HEALTH_JSON"; then
    echo "Error: expected ok=true from kira-init health IPC" >&2
    exit 1
fi

echo "--- kira-ctl ping \"$INIT_SOCK\" --json"
PING_JSON="$(./build/kira-ctl ping "$INIT_SOCK" --json)"
validate_json "kira-ctl ping --json" "$PING_JSON"
if ! node -e "const data = JSON.parse(process.argv[1]); if (data.ok !== true || typeof data.rtt_ms !== 'number' || !Number.isFinite(data.rtt_ms) || data.rtt_ms < 0) { process.exit(1); }" "$PING_JSON"; then
    echo "Error: expected ok=true and numeric rtt_ms from kira-ctl ping --json" >&2
    exit 1
fi

echo "--- kira-ctl supervisor-uptime --sock \"$INIT_SOCK\" --json"
SUPERVISOR_UPTIME_JSON="$(./build/kira-ctl supervisor-uptime --sock "$INIT_SOCK" --json)"
validate_json "kira-ctl supervisor-uptime --json" "$SUPERVISOR_UPTIME_JSON"
if ! node -e "const data = JSON.parse(process.argv[1]); if (data.ok !== true || typeof data.uptime_sec !== 'number' || !Number.isFinite(data.uptime_sec) || data.uptime_sec < 0) { process.exit(1); }" "$SUPERVISOR_UPTIME_JSON"; then
    echo "Error: expected ok=true and numeric uptime_sec from kira-ctl supervisor-uptime --json" >&2
    exit 1
fi

echo "--- kira-ctl supervisor-metrics --sock \"$INIT_SOCK\" --json"
SUPERVISOR_METRICS_JSON="$(./build/kira-ctl supervisor-metrics --sock "$INIT_SOCK" --json)"
validate_json "kira-ctl supervisor-metrics --json" "$SUPERVISOR_METRICS_JSON"
if ! node -e "const data = JSON.parse(process.argv[1]); if (data.ok !== true || typeof data.uptime_sec !== 'number' || !Number.isFinite(data.uptime_sec) || data.uptime_sec < 0) { process.exit(1); }" "$SUPERVISOR_METRICS_JSON"; then
    echo "Error: expected ok=true and numeric uptime_sec from kira-ctl supervisor-metrics --json" >&2
    exit 1
fi

echo "--- kira-ctl doctor --sock \"$INIT_SOCK\" --json"
DOCTOR_CLI_JSON="$(./build/kira-ctl doctor --sock "$INIT_SOCK" --json)"
validate_json "kira-ctl doctor --json" "$DOCTOR_CLI_JSON"

echo "--- kira-ctl ai \"$AI_SOCK\" \"JSON:status\""
AI_JSON="$(./build/kira-ctl ai "$AI_SOCK" "JSON:status")"
validate_json "kira-ctl ai" "$AI_JSON"

echo "--- HTTP GET http://127.0.0.1:$HTTP_PORT/api/status"
HTTP_JSON="$(node -e "fetch('http://127.0.0.1:${HTTP_PORT}/api/status').then(async r => { if (!r.ok) { console.error('HTTP ' + r.status); process.exit(1); } const body = await r.text(); JSON.parse(body); console.log(body); }).catch(err => { console.error(err.message); process.exit(1); });")"
validate_json "kira-ctl serve-http /api/status" "$HTTP_JSON"

echo "--- HTTP GET http://127.0.0.1:$HTTP_PORT/api/doctor"
DOCTOR_HTTP_JSON="$(node -e "fetch('http://127.0.0.1:${HTTP_PORT}/api/doctor').then(async r => { if (!r.ok) { console.error('HTTP ' + r.status); process.exit(1); } const body = await r.text(); JSON.parse(body); console.log(body); }).catch(err => { console.error(err.message); process.exit(1); });")"
validate_json "kira-ctl serve-http /api/doctor" "$DOCTOR_HTTP_JSON"

echo "--- HTTP GET http://127.0.0.1:$HTTP_PORT/api/version"
VERSION_HTTP_JSON="$(node -e "fetch('http://127.0.0.1:${HTTP_PORT}/api/version').then(async r => { if (!r.ok) { console.error('HTTP ' + r.status); process.exit(1); } const body = await r.text(); JSON.parse(body); console.log(body); }).catch(err => { console.error(err.message); process.exit(1); });")"
validate_json "kira-ctl serve-http /api/version" "$VERSION_HTTP_JSON"
if ! node -e "const data = JSON.parse(process.argv[1]); if (!JSON.stringify(data).includes('0.1.0-alpha')) { process.exit(1); }" "$VERSION_HTTP_JSON"; then
    echo "Error: expected /api/version JSON payload to contain \"0.1.0-alpha\"" >&2
    exit 1
fi

echo "--- HTTP exact-port loopback Host header enforcement"
WRONG_PORT=$(( HTTP_PORT == 65535 ? 65534 : HTTP_PORT + 1 ))
assert_http_host_status "$HTTP_PORT" "127.0.0.1:${HTTP_PORT}" "200" "valid 127.0.0.1:${HTTP_PORT}"
assert_http_host_status "$HTTP_PORT" "localhost:${HTTP_PORT}" "200" "valid localhost:${HTTP_PORT}"
assert_http_host_status "$HTTP_PORT" "127.0.0.1:${WRONG_PORT}" "400" "wrong-port 127.0.0.1:${WRONG_PORT}"
assert_http_host_status "$HTTP_PORT" "localhost:${WRONG_PORT}" "400" "wrong-port localhost:${WRONG_PORT}"
echo "--- HTTP GET http://127.0.0.1:$HTTP_PORT/api/supervisor/uptime"
SUP_UPTIME_HTTP_JSON="$(node -e "fetch('http://127.0.0.1:${HTTP_PORT}/api/supervisor/uptime').then(async r => { if (!r.ok) { console.error('HTTP ' + r.status); process.exit(1); } const body = await r.text(); JSON.parse(body); console.log(body); }).catch(err => { console.error(err.message); process.exit(1); });")"
validate_json "kira-ctl serve-http /api/supervisor/uptime" "$SUP_UPTIME_HTTP_JSON"
if ! node -e "const data = JSON.parse(process.argv[1]); if (data.ok !== true || typeof data.uptime_sec !== 'number' || !Number.isFinite(data.uptime_sec) || data.uptime_sec < 0) { process.exit(1); }" "$SUP_UPTIME_HTTP_JSON"; then
    echo "Error: expected ok=true and numeric uptime_sec from /api/supervisor/uptime" >&2
    exit 1
fi

if [[ "$HTTP_PORT" != "80" ]]; then
    assert_http_host_status "$HTTP_PORT" "127.0.0.1" "400" "portless 127.0.0.1 (non-80 port rejected)"
    assert_http_host_status "$HTTP_PORT" "evil.example.com" "400" "foreign evil.example.com"
fi
assert_http_host_status "$HTTP_PORT" "evil.example:${HTTP_PORT}" "400" "non-loopback evil.example:${HTTP_PORT}"
assert_http_host_status "$HTTP_PORT" "__OMIT__" "400" "missing Host header"

echo "==> [3/4] Shutting down all 3 daemons cleanly via SIGTERM"
stop_daemon_sigterm "$INIT_PID" "kira-init"
INIT_PID=""
stop_daemon_sigterm "$AI_PID" "kira-ai"
AI_PID=""
stop_daemon_sigterm "$HTTP_PID" "kira-ctl serve-http"
HTTP_PID=""

echo "==> [4/4] Verifying UNIX domain socket cleanup"
if [[ -e "$INIT_SOCK" || -S "$INIT_SOCK" ]]; then
    echo "Error: kira-init socket was not cleaned up on SIGTERM: $INIT_SOCK" >&2
    exit 1
fi
if [[ -e "$AI_SOCK" || -S "$AI_SOCK" ]]; then
    echo "Error: kira-ai socket was not cleaned up on SIGTERM: $AI_SOCK" >&2
    exit 1
fi

echo "==> PASS: All 3 KiraOS core daemons verified (0600 sockets, health IPC, ping --json, supervisor-uptime --json, supervisor-metrics --json, doctor CLI & /api/doctor, /api/version, exact-port loopback Host enforcement, valid JSON) and shut down cleanly with sockets removed."
