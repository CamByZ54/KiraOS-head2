#!/usr/bin/env bash
# kira-bench.sh — Safe KiraOS v0.1.0-alpha Userland Benchmark Script
# Measures wall-clock execution time (in ms) for headless compositor rendering
# and core daemon self-tests without modifying repository or system state.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

TMP_PPM="$(mktemp /tmp/kira_bench_XXXXXX.ppm)"
TMP_LOG="$(mktemp /tmp/kira_bench_XXXXXX.log)"
cleanup() {
    rm -f "$TMP_PPM" "$TMP_LOG"
}
trap cleanup EXIT

# Verify required binaries are built
REQUIRED_BINS=(
    "$ROOT_DIR/build/kira-compositor"
    "$ROOT_DIR/build/kira-pkg"
    "$ROOT_DIR/build/kira-run"
    "$ROOT_DIR/build/kira-ai"
    "$ROOT_DIR/build/kira-init"
    "$ROOT_DIR/build/kira-ctl"
)
for bin in "${REQUIRED_BINS[@]}"; do
    if [[ ! -x "$bin" ]]; then
        echo "[kira-bench] ERROR: Missing executable '$bin'. Run 'make -j\$(nproc)' first." >&2
        exit 1
    fi
done

PASS=0
FAIL=0
TOTAL_MS=0
ROWS=()

bench_cmd() {
    local label="$1"
    shift
    local t0 t1 dur rc
    t0="$(date +%s%3N)"
    if "$@" >"$TMP_LOG" 2>&1; then
        rc=0
    else
        rc=$?
    fi
    t1="$(date +%s%3N)"
    dur=$((t1 - t0))
    TOTAL_MS=$((TOTAL_MS + dur))

    if [[ "$rc" -eq 0 ]]; then
        PASS=$((PASS + 1))
        ROWS+=("$(printf " %-34s | PASS   | %8d ms | exit 0" "$label" "$dur")")
    else
        FAIL=$((FAIL + 1))
        ROWS+=("$(printf " %-34s | FAIL   | %8d ms | exit %d" "$label" "$dur" "$rc")")
        echo "  [FAIL] $label (exit $rc)" >&2
        sed 's/^/    | /' "$TMP_LOG" >&2
    fi
}

bench_cmd "kira-compositor (headless render)" "$ROOT_DIR/build/kira-compositor" --render-ppm "$TMP_PPM"
bench_cmd "kira-pkg --selftest"               "$ROOT_DIR/build/kira-pkg" --selftest
bench_cmd "kira-run --selftest"               "$ROOT_DIR/build/kira-run" --selftest
bench_cmd "kira-ai --selftest"                "$ROOT_DIR/build/kira-ai" --selftest
bench_cmd "kira-init --selftest"              "$ROOT_DIR/build/kira-init" --selftest
bench_cmd "kira-ctl status --json"            "$ROOT_DIR/build/kira-ctl" status --json

echo "========================================================================"
echo " KiraOS v0.1.0-alpha Benchmark Results"
echo "========================================================================"
printf " %-34s | %-6s | %-11s | %s\n" "BENCHMARK" "STATUS" "TIME (ms)" "RESULT"
echo " -----------------------------------+--------+-------------+------------"
for row in "${ROWS[@]}"; do
    echo "$row"
done
echo "------------------------------------------------------------------------"
printf " SUMMARY: %d/%d PASS | TOTAL TIME: %d ms\n" "$PASS" "$((PASS + FAIL))" "$TOTAL_MS"
echo "========================================================================"

[[ "$FAIL" -eq 0 ]]
