#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

SOCK_PATH="/tmp/kira_demo.sock"
OUT_PNG="/tmp/kiraos_live_demo.png"
AI_PID=""
PKG_TMPDIR=""

cleanup() {
    if [[ -n "$AI_PID" ]] && kill -0 "$AI_PID" 2>/dev/null; then
        kill "$AI_PID" 2>/dev/null || true
        wait "$AI_PID" 2>/dev/null || true
    fi
    rm -f "$SOCK_PATH"
    if [[ -n "$PKG_TMPDIR" ]] && [[ -d "$PKG_TMPDIR" ]]; then
        rm -rf "$PKG_TMPDIR"
    fi
}
trap cleanup EXIT INT TERM

run_w28_check() {
    local expected="$1"
    shift
    echo "--- $*"
    local out rc=0
    out="$(timeout 15 "$@" 2>&1)" || rc=$?
    printf '%s\n' "$out"
    if [[ "$rc" -ne 0 ]]; then
        echo "Error: $* failed with exit code $rc" >&2
        exit "$rc"
    fi
    if [[ "$out" != *"$expected"* ]]; then
        echo "Error: $* did not emit expected marker '$expected'" >&2
        exit 1
    fi
}

rm -f "$SOCK_PATH" "$OUT_PNG"

echo "==> [1/9] System status telemetry (kira-ctl status --json)"
./build/kira-ctl status --json | python3 -m json.tool

echo "==> [2/9] Security posture audit (kira-ctl security-audit --json)"
./build/kira-ctl security-audit --json | python3 -m json.tool

echo "==> [3/9] Universal binary execution plan (kira-ctl run-plan Cyberpunk2077.exe --json)"
./build/kira-ctl run-plan Cyberpunk2077.exe --json | python3 -m json.tool

echo "==> [4/9] Live KiraAI daemon & IPC queries (kira-ai --daemon + kira-ctl ai)"
./build/kira-ai --daemon "$SOCK_PATH" &
AI_PID=$!

for _ in $(seq 1 50); do
    if [[ -S "$SOCK_PATH" ]]; then
        break
    fi
    if ! kill -0 "$AI_PID" 2>/dev/null; then
        echo "Error: kira-ai daemon exited prematurely." >&2
        exit 1
    fi
    sleep 0.1
done

if [[ ! -S "$SOCK_PATH" ]]; then
    echo "Error: timed out waiting for $SOCK_PATH" >&2
    exit 1
fi

SOCK_PERMS="$(stat -c '%a' "$SOCK_PATH")"
if [[ "$SOCK_PERMS" != "600" ]]; then
    echo "Error: expected $SOCK_PATH permissions 600, got $SOCK_PERMS" >&2
    exit 1
fi
echo "--- verified socket permissions: $SOCK_PATH ($SOCK_PERMS)"

echo "--- kira-ctl ai \"$SOCK_PATH\" \"run gta\""
./build/kira-ctl ai "$SOCK_PATH" "run gta"
echo "--- kira-ctl ai \"$SOCK_PATH\" \"JSON:status\""
./build/kira-ctl ai "$SOCK_PATH" "JSON:status"
echo "--- kira-ctl ai \"$SOCK_PATH\" \"JSON:mem\""
MEM_JSON="$(./build/kira-ctl ai "$SOCK_PATH" "JSON:mem")"
printf '%s\n' "$MEM_JSON"
if ! printf '%s\n' "$MEM_JSON" | python3 -c 'import json, sys; data = json.load(sys.stdin); sys.exit(0 if "Committed_AS=" in json.dumps(data) else 1)'; then
    echo "Error: JSON:mem did not return valid JSON containing Committed_AS=" >&2
    exit 1
fi
echo "--- kira-ctl ai \"$SOCK_PATH\" \"JSON:uptime\""
./build/kira-ctl ai "$SOCK_PATH" "JSON:uptime"
echo "--- kira-ctl ai \"$SOCK_PATH\" \"JSON:disk\""
./build/kira-ctl ai "$SOCK_PATH" "JSON:disk"
echo "--- kira-ctl ai \"$SOCK_PATH\" \"JSON:sandbox\""
./build/kira-ctl ai "$SOCK_PATH" "JSON:sandbox"
echo "--- kira-ctl ai \"$SOCK_PATH\" \"JSON:load\""
./build/kira-ctl ai "$SOCK_PATH" "JSON:load"
echo "--- kira-ctl ai \"$SOCK_PATH\" \"JSON:net\""
./build/kira-ctl ai "$SOCK_PATH" "JSON:net"
echo "--- kira-ctl ai \"$SOCK_PATH\" \"JSON:procs\""
./build/kira-ctl ai "$SOCK_PATH" "JSON:procs"
echo "--- kira-ctl ai \"$SOCK_PATH\" \"JSON:env\""
./build/kira-ctl ai "$SOCK_PATH" "JSON:env"
echo "--- kira-ctl ai \"$SOCK_PATH\" \"JSON:mounts\""
./build/kira-ctl ai "$SOCK_PATH" "JSON:mounts"
echo "--- kira-ctl ai \"$SOCK_PATH\" \"JSON:fd\""
./build/kira-ctl ai "$SOCK_PATH" "JSON:fd"
echo "--- kira-ctl ai \"$SOCK_PATH\" \"JSON:limits\""
./build/kira-ctl ai "$SOCK_PATH" "JSON:limits" | python3 -m json.tool
echo "--- kira-ctl ai \"$SOCK_PATH\" \"JSON:cgroup\""
./build/kira-ctl ai "$SOCK_PATH" "JSON:cgroup" | python3 -m json.tool
echo "--- kira-ctl ai \"$SOCK_PATH\" \"JSON:sched\""
./build/kira-ctl ai "$SOCK_PATH" "JSON:sched" | python3 -m json.tool
echo "--- kira-ctl ai \"$SOCK_PATH\" \"JSON:caps\""
CAPS_JSON="$(./build/kira-ctl ai "$SOCK_PATH" "JSON:caps")"
printf '%s\n' "$CAPS_JSON" | python3 -m json.tool
if ! printf '%s\n' "$CAPS_JSON" | python3 -c 'import json, sys; data = json.load(sys.stdin); sys.exit(0 if "CapInh=" in json.dumps(data) else 1)'; then
    echo "Error: JSON:caps did not return valid JSON containing CapInh=" >&2
    exit 1
fi
echo "--- verified enriched KiraMCP v2 telemetry: JSON:mem (Committed_AS=) & JSON:caps (CapInh=)"

echo "==> [5/9] Atomic A/B package lifecycle (kira-pkg pack -> verify -> info -> install -> rollback -> list -> gc -> audit -> export-manifest -> verify-manifest -> diff-manifest -> audit-store)"
PKG_TMPDIR="$(mktemp -d)"
PKG_STORE="$PKG_TMPDIR/store"
PKG_MANIFEST="$PKG_TMPDIR/manifest.json"
printf 'kiraos-demo-payload-v1\n' > "$PKG_TMPDIR/demo_v1.bin"
printf 'kiraos-demo-payload-v2\n' > "$PKG_TMPDIR/demo_v2.bin"

./build/kira-pkg --pack demo.app "$PKG_TMPDIR/demo_v1.bin" "$PKG_TMPDIR/demo_v1.kira"
./build/kira-pkg --verify "$PKG_TMPDIR/demo_v1.kira"
echo "--- kira-pkg info \"$PKG_TMPDIR/demo_v1.kira\" --json"
./build/kira-pkg info "$PKG_TMPDIR/demo_v1.kira" --json | python3 -m json.tool
./build/kira-pkg install "$PKG_TMPDIR/demo_v1.kira" "$PKG_STORE"

./build/kira-pkg --pack demo.app "$PKG_TMPDIR/demo_v2.bin" "$PKG_TMPDIR/demo_v2.kira"
./build/kira-pkg --verify "$PKG_TMPDIR/demo_v2.kira"
./build/kira-pkg install "$PKG_TMPDIR/demo_v2.kira" "$PKG_STORE"

./build/kira-pkg rollback demo.app "$PKG_STORE"
./build/kira-pkg list "$PKG_STORE"
echo "--- kira-pkg gc \"$PKG_STORE\""
./build/kira-pkg gc "$PKG_STORE"
echo "--- kira-pkg audit \"$PKG_STORE\" --json"
./build/kira-pkg audit "$PKG_STORE" --json | python3 -m json.tool
echo "--- kira-pkg export-manifest \"$PKG_STORE\" --json > \"$PKG_MANIFEST\""
./build/kira-pkg export-manifest "$PKG_STORE" --json > "$PKG_MANIFEST"
python3 -m json.tool < "$PKG_MANIFEST"
echo "--- kira-pkg verify-manifest \"$PKG_STORE\" \"$PKG_MANIFEST\" --json"
./build/kira-pkg verify-manifest "$PKG_STORE" "$PKG_MANIFEST" --json | python3 -m json.tool
echo "--- kira-pkg diff-manifest \"$PKG_MANIFEST\" \"$PKG_MANIFEST\" --json"
./build/kira-pkg diff-manifest "$PKG_MANIFEST" "$PKG_MANIFEST" --json | python3 -m json.tool
echo "--- kira-pkg audit-store --store \"$PKG_STORE\" --json"
AUDIT_STORE_JSON="$(./build/kira-pkg audit-store --store "$PKG_STORE" --json)"
printf '%s\n' "$AUDIT_STORE_JSON" | python3 -m json.tool
if ! printf '%s\n' "$AUDIT_STORE_JSON" | python3 -c 'import json, sys; data = json.load(sys.stdin); sys.exit(0 if data.get("ok") is True else 1)'; then
    echo "Error: kira-pkg audit-store did not return ok: true" >&2
    exit 1
fi

echo "==> [6/9] Rendering 1024x768 live desktop PNG via kira-compositor"
timeout 15 ./build/kira-compositor --demo-ipc "$SOCK_PATH" "$OUT_PNG"

echo "==> [7/9] Wave 26 Live Verification (kABI audit, DLC selftest, compositor T2, compat selftest, KiraAI selftest)"
echo "--- kira-ctl kabi-audit --json"
timeout 15 ./build/kira-ctl kabi-audit --json | python3 -m json.tool
echo "--- kira-pkg --dlc-selftest"
timeout 15 ./build/kira-pkg --dlc-selftest
echo "--- kira-compositor --selftest-t2"
timeout 15 ./build/kira-compositor --selftest-t2
echo "--- kira-run --compat-selftest"
timeout 15 ./build/kira-run --compat-selftest
echo "--- kira-ai --selftest"
timeout 15 ./build/kira-ai --selftest

echo "==> [8/9] Wave 27 Live Verification (RFC-W27-T1..T4: KiraTrainGuard, EMPOP-v1, compositor T2, HorizonDNS, Kira-FHR 250 Hz ring, KiraAI Cycle 7)"
echo "--- kira-ctl train-status --json (KiraTrainGuard)"
timeout 15 ./build/kira-ctl train-status --json | python3 -m json.tool
echo "--- kira-ctl policy-status --json (EMPOP-v1)"
timeout 15 ./build/kira-ctl policy-status --json | python3 -m json.tool
echo "--- kira-compositor --selftest-t2 (Akshara + AmbientDrop + Thermal Blur-Shed + K7 Salvage)"
timeout 15 ./build/kira-compositor --selftest-t2
echo "--- kira-run --horizon-selftest (HorizonDNS)"
timeout 15 ./build/kira-run --horizon-selftest
echo "--- kira-run --fhr-selftest (Kira-FHR 250 Hz ring)"
timeout 15 ./build/kira-run --fhr-selftest
echo "--- kira-ai --selftest (KiraAI Cycle 7 G7/G11/G6/G14/G1/G8/K8)"
timeout 15 ./build/kira-ai --selftest

echo "==> [9/9] Wave 28 End-to-End Verification (v0.1.0-alpha: RFC-W28-T1..T4)"
run_w28_check 'RFC-W28-T1 PASS' ./build/kira-init --selftest
run_w28_check 'RFC-W28-T1 RELOCCAS PASS' ./build/kira-pkg --selftest
run_w28_check 'RFC-W28-T2 selftest PASS' ./build/kira-compositor --selftest-t2
run_w28_check 'RFC-W28-T3 --w28-selftest PASS' ./build/kira-run --w28-selftest
run_w28_check 'RFC-W28-T4 selftest PASS' ./build/kira-ai --selftest
run_w28_check 'RFC-W28-T1 PASS' ./build/kira-ctl --selftest

echo "==> Live demo complete: $OUT_PNG"
