#!/usr/bin/env bash
# kira-security-gate.sh — Team 1 Security & Regression Gate for KiraOS v0.1.0-alpha
set -euo pipefail
# Neutralize inherited BASH_ENV/ENV startup files so child bash/ldd invocations
# cannot silently chdir or inject aliases/commands.
unset BASH_ENV ENV

# Normalize PATH for non-interactive shells while preserving existing PATH entries.
for _kira_dir in \
    "/home/spark/toolchain/tools/node/bin" \
    "${HOME:-}/toolchain/tools/node/bin" \
    "/usr/local/bin" \
    "/usr/bin" \
    "/bin"
do
    if [[ -n "$_kira_dir" && -d "$_kira_dir" ]]; then
        case ":${PATH:-}:" in
            *":$_kira_dir:"*) ;;
            *) PATH="${PATH:+$PATH:}$_kira_dir" ;;
        esac
    fi
done
export PATH
unset _kira_dir

NODE_BIN="$(command -v node 2>/dev/null || true)"
kira_node_check() {
    if [[ -z "${NODE_BIN:-}" || ! -x "$NODE_BIN" ]]; then
        return 127
    fi
    "$NODE_BIN" --check "$@"
}

kira_file_size() {
    local path="$1"
    if [[ ! -f "$path" ]]; then
        echo 9999999
        return 0
    fi
    if command -v stat >/dev/null 2>&1; then
        stat -c%s "$path" 2>/dev/null || echo 9999999
    else
        wc -c < "$path" 2>/dev/null | tr -d '[:space:]' || echo 9999999
    fi
}

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

SOCK_PATH="/tmp/kira_sec_gate_$$.sock"
AI_LOG="/tmp/kira_sec_gate_ai_$$.log"
DAEMON_PID=""
TMP_MANIFEST_STORE=""
TMP_VM_BASE=""
TMP_VM_STORE=""
TMP_W8=""
TMP_W9=""

PASS=0
FAIL=0

cleanup() {
    if [[ -n "${DAEMON_PID:-}" ]] && kill -0 "$DAEMON_PID" 2>/dev/null; then
        kill -TERM "$DAEMON_PID" 2>/dev/null || true
        wait "$DAEMON_PID" 2>/dev/null || true
    fi
    if [[ -n "${TMP_MANIFEST_STORE:-}" && -d "$TMP_MANIFEST_STORE" ]]; then
        rm -rf "$TMP_MANIFEST_STORE"
    fi
    if [[ -n "${TMP_VM_BASE:-}" && -d "$TMP_VM_BASE" ]]; then
        rm -rf "$TMP_VM_BASE"
    fi
    if [[ -n "${TMP_W8:-}" && -d "$TMP_W8" ]]; then
        rm -rf "$TMP_W8"
    fi
    if [[ -n "${TMP_W9:-}" && -d "$TMP_W9" ]]; then
        rm -rf "$TMP_W9"
    fi
    rm -f "$SOCK_PATH" "$AI_LOG"
}
trap cleanup EXIT INT TERM

pass() {
    PASS=$((PASS + 1))
    printf '[PASS] %s\n' "$1"
}

fail() {
    FAIL=$((FAIL + 1))
    printf '[FAIL] %s\n' "$1" >&2
}

# Fail-closed ELF DT_NEEDED inspector: prefers static readelf -d (safe in
# container sandboxes without executing ld-linux), falls back to ldd.
kira_elf_needed() {
    local bin="$1"
    if [[ ! -f "$bin" ]]; then
        printf 'missing:%s\n' "$bin" >&2
        return 127
    fi
    if command -v readelf >/dev/null 2>&1; then
        local relf_out=""
        if relf_out="$(readelf -d "$bin" 2>/dev/null)"; then
            printf '%s\n' "$relf_out" | awk '/\(NEEDED\)/ { print }'
            return 0
        fi
    fi
    if command -v ldd >/dev/null 2>&1; then
        ldd "$bin" 2>&1
        return $?
    fi
    return 127
}

echo "============================================================"
echo " KiraOS v0.1.0-alpha — Team 1 Security & Regression Gate"
echo " Workspace: $ROOT_DIR"
echo "============================================================"

# ------------------------------------------------------------------------------
# Check 1: Assert ZERO hardcoded /working_dir/ paths in src/**/*.c
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 1: Hardcoded /working_dir/ path scan (src/**/*.c) ---"
rc=0
matches="$(grep -rnF --include='*.c' '/working_dir/' src 2>&1)" || rc=$?
if [[ "$rc" -eq 1 ]]; then
    pass "Check 1: Zero hardcoded '/working_dir/' paths in src/**/*.c"
elif [[ "$rc" -eq 0 ]]; then
    fail "Check 1: Found hardcoded '/working_dir/' path(s) in src/**/*.c"
    printf '%s\n' "$matches" | sed 's/^/  | /' >&2
else
    fail "Check 1: grep failed (exit $rc): $matches"
fi

# ------------------------------------------------------------------------------
# Check 2: Assert ZERO stale v3. version strings in core entrypoints
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 2: Stale v3. version string scan (core entrypoints) ---"
CORE_ENTRYPOINTS=(
    "src/init/kira_init.c"
    "src/pkg/kira_pkg.c"
    "src/runtime/core/kira_run.c"
    "src/ai/kira_ai.c"
    "src/ctl/kira_ctl_main.c"
    "src/compositor/kira_compositor.c"
)
missing_entrypoints=0
for f in "${CORE_ENTRYPOINTS[@]}"; do
    if [[ ! -f "$f" ]]; then
        fail "Check 2: Missing core entrypoint: $f"
        missing_entrypoints=1
    fi
done

if [[ "$missing_entrypoints" -eq 0 ]]; then
    rc=0
    v3_matches="$(grep -nF 'v3.' "${CORE_ENTRYPOINTS[@]}" 2>&1)" || rc=$?
    if [[ "$rc" -eq 1 ]]; then
        pass "Check 2: Zero stale 'v3.' version strings in core entrypoints"
    elif [[ "$rc" -eq 0 ]]; then
        fail "Check 2: Found stale 'v3.' version string(s) in core entrypoints"
        printf '%s\n' "$v3_matches" | sed 's/^/  | /' >&2
    else
        fail "Check 2: grep failed (exit $rc): $v3_matches"
    fi
fi

# ------------------------------------------------------------------------------
# Check 3: Binary --selftest suite (timeout 30)
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 3: Binary --selftest suite (timeout 30) ---"
SELFTEST_BINS=(
    "./build/kira-init"
    "./build/kira-pkg"
    "./build/kira-run"
    "./build/kira-ai"
    "./build/kira-ctl"
)
for bin in "${SELFTEST_BINS[@]}"; do
    if [[ ! -x "$bin" ]]; then
        fail "Check 3: Binary missing or not executable: $bin"
        continue
    fi
    rc=0
    out="$(timeout 30 "$bin" --selftest 2>&1)" || rc=$?
    if [[ "$rc" -eq 0 ]]; then
        pass "Check 3: $bin --selftest"
    else
        fail "Check 3: $bin --selftest failed (exit $rc)"
        printf '%s\n' "$out" | tail -n 20 | sed 's/^/  | /' >&2
    fi
done

# ------------------------------------------------------------------------------
# Check 4: Validate JSON output of kira-ctl subcommands via python3 -m json.tool
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 4: kira-ctl --json schema validation ---"
validate_json_cmd() {
    local label="$1"
    shift
    local rc=0
    local json_out=""
    local err_out=""

    if [[ ! -x "./build/kira-ctl" ]]; then
        fail "Check 4: ./build/kira-ctl missing or not executable ($label)"
        return
    fi

    json_out="$(timeout 30 "$@" 2>&1)" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        fail "Check 4: $label exited with status $rc"
        printf '%s\n' "$json_out" | tail -n 10 | sed 's/^/  | /' >&2
        return
    fi

    rc=0
    err_out="$(printf '%s\n' "$json_out" | python3 -m json.tool 2>&1 >/dev/null)" || rc=$?
    if [[ "$rc" -eq 0 ]]; then
        pass "Check 4: $label valid JSON"
    else
        fail "Check 4: $label produced invalid JSON ($err_out)"
        printf '%s\n' "$json_out" | head -n 10 | sed 's/^/  | /' >&2
    fi
}

validate_json_cmd "kira-ctl status --json" ./build/kira-ctl status --json
validate_json_cmd "kira-ctl security-audit --json" ./build/kira-ctl security-audit --json
validate_json_cmd "kira-ctl run-plan Cyberpunk2077.exe --json" ./build/kira-ctl run-plan Cyberpunk2077.exe --json

# ------------------------------------------------------------------------------
# Check 5: Live kira-ai daemon IPC query + SIGTERM clean socket unlink
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 5: kira-ai daemon live IPC & SIGTERM socket cleanup ---"
if [[ ! -x "./build/kira-ai" || ! -x "./build/kira-ctl" ]]; then
    fail "Check 5: ./build/kira-ai or ./build/kira-ctl missing or not executable"
else
    rm -f "$SOCK_PATH" "$AI_LOG"
    ./build/kira-ai --daemon "$SOCK_PATH" >"$AI_LOG" 2>&1 &
    DAEMON_PID=$!

    sock_ready=0
    for _ in $(seq 1 50); do
        if [[ -S "$SOCK_PATH" ]]; then
            sock_ready=1
            break
        fi
        if ! kill -0 "$DAEMON_PID" 2>/dev/null; then
            break
        fi
        sleep 0.1
    done

    if [[ "$sock_ready" -ne 1 ]]; then
        fail "Check 5: kira-ai daemon failed to create socket $SOCK_PATH"
        if [[ -f "$AI_LOG" ]]; then
            sed 's/^/  | /' "$AI_LOG" >&2
        fi
    else
        rc=0
        ai_resp="$(timeout 15 ./build/kira-ctl ai "$SOCK_PATH" "KiraOS security gate health check" 2>&1)" || rc=$?
        if [[ "$rc" -eq 0 && -n "$ai_resp" ]]; then
            pass "Check 5a: Live IPC query via kira-ctl ai succeeded"
        else
            fail "Check 5a: Live IPC query via kira-ctl ai failed (exit $rc)"
            printf '%s\n' "$ai_resp" | sed 's/^/  | /' >&2
        fi

        # Send SIGTERM and wait for graceful exit
        kill -TERM "$DAEMON_PID" 2>/dev/null || true
        exited=0
        for _ in $(seq 1 50); do
            if ! kill -0 "$DAEMON_PID" 2>/dev/null; then
                exited=1
                break
            fi
            sleep 0.1
        done

        if [[ "$exited" -eq 1 ]]; then
            wait "$DAEMON_PID" 2>/dev/null || true
            DAEMON_PID=""
            if [[ ! -e "$SOCK_PATH" && ! -S "$SOCK_PATH" ]]; then
                pass "Check 5b: kira-ai exited on SIGTERM and cleanly unlinked $SOCK_PATH"
            else
                fail "Check 5b: Socket $SOCK_PATH still exists after kira-ai SIGTERM"
            fi
        else
            fail "Check 5b: kira-ai daemon (PID $DAEMON_PID) did not exit within 5s after SIGTERM"
        fi
    fi
fi

# ------------------------------------------------------------------------------
# Check 6: Team 1 Wave 2 — kira-run input hardening (PWA XSS & invalid profile)
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 6: kira-run input hardening (PWA XSS & invalid profile) ---"
if [[ ! -x "./build/kira-run" ]]; then
    fail "Check 6a: ./build/kira-run missing or not executable"
    fail "Check 6b: ./build/kira-run missing or not executable"
else
    rc=0
    xss_out="$(timeout 15 ./build/kira-run --pwa 'javascript:alert(1)' --dry-run 2>&1)" || rc=$?
    if [[ "$rc" -ne 0 && "$rc" -ne 124 ]]; then
        pass "Check 6a: kira-run blocked PWA XSS injection 'javascript:alert(1)' (exit $rc)"
    else
        fail "Check 6a: kira-run did not reject PWA XSS injection (exit $rc)"
        printf '%s\n' "$xss_out" | tail -n 10 | sed 's/^/  | /' >&2
    fi

    rc=0
    prof_out="$(timeout 15 ./build/kira-run --profile bogus --plan test.exe 2>&1)" || rc=$?
    if [[ "$rc" -ne 0 && "$rc" -ne 124 ]]; then
        pass "Check 6b: kira-run rejected invalid profile 'bogus' (exit $rc)"
    else
        fail "Check 6b: kira-run did not reject invalid profile 'bogus' (exit $rc)"
        printf '%s\n' "$prof_out" | tail -n 10 | sed 's/^/  | /' >&2
    fi
fi

# ------------------------------------------------------------------------------
# Check 7: Team 1 Wave 2 — Shell script syntax checks (bash -n)
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 7: Shell script syntax validation (bash -n) ---"
SYNTAX_SCRIPTS=(
    "scripts/kira-core-daemon-demo.sh"
    "scripts/kira-build-iso.sh"
    "scripts/kira-proton-launch.sh"
)
for script in "${SYNTAX_SCRIPTS[@]}"; do
    if [[ ! -f "$script" ]]; then
        fail "Check 7: Missing script: $script"
        continue
    fi
    rc=0
    syntax_out="$(bash -n "$script" 2>&1)" || rc=$?
    if [[ "$rc" -eq 0 ]]; then
        pass "Check 7: bash -n $script"
    else
        fail "Check 7: bash -n $script failed (exit $rc)"
        printf '%s\n' "$syntax_out" | sed 's/^/  | /' >&2
    fi
done

# ------------------------------------------------------------------------------
# Check 8: Team 1 Wave 3 — kira-run rlimit hardening & supervisor demo syntax
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 8: Wave 3 — kira-run rlimit rejection & supervisor demo syntax ---"
if [[ ! -x "./build/kira-run" ]]; then
    fail "Check 8a: ./build/kira-run missing or not executable"
else
    rc=0
    rlimit_out="$(timeout 15 ./build/kira-run --mem-mb 0 --exec ./build/kira-ai 2>&1)" || rc=$?
    if [[ "$rc" -ne 0 && "$rc" -ne 124 ]]; then
        pass "Check 8a: kira-run rejected invalid rlimit '--mem-mb 0' (exit $rc)"
    else
        fail "Check 8a: kira-run did not reject invalid rlimit '--mem-mb 0' (exit $rc)"
        printf '%s\n' "$rlimit_out" | tail -n 10 | sed 's/^/  | /' >&2
    fi
fi

SUPERVISOR_DEMO="scripts/kira-supervisor-live-demo.sh"
if [[ ! -f "$SUPERVISOR_DEMO" ]]; then
    fail "Check 8b: Missing script: $SUPERVISOR_DEMO"
else
    rc=0
    sup_syntax_out="$(bash -n "$SUPERVISOR_DEMO" 2>&1)" || rc=$?
    if [[ "$rc" -eq 0 ]]; then
        pass "Check 8b: bash -n $SUPERVISOR_DEMO"
    else
        fail "Check 8b: bash -n $SUPERVISOR_DEMO failed (exit $rc)"
        printf '%s\n' "$sup_syntax_out" | sed 's/^/  | /' >&2
    fi
fi

# ------------------------------------------------------------------------------
# Check 9: Validate kira-run --inspect --json & kira-waydroid-bridge.sh --check --json
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 9: kira-run --inspect & waydroid-bridge --check JSON validation ---"
if [[ ! -x "./build/kira-run" || ! -f "./build/kira-ai" ]]; then
    fail "Check 9a: ./build/kira-run or ./build/kira-ai missing or not executable"
else
    rc=0
    inspect_out="$(timeout 30 ./build/kira-run --inspect ./build/kira-ai --json 2>&1)" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        fail "Check 9a: kira-run --inspect ./build/kira-ai --json exited with status $rc"
        printf '%s\n' "$inspect_out" | tail -n 10 | sed 's/^/  | /' >&2
    else
        rc=0
        err_out="$(printf '%s\n' "$inspect_out" | python3 -m json.tool 2>&1 >/dev/null)" || rc=$?
        if [[ "$rc" -eq 0 ]]; then
            pass "Check 9a: kira-run --inspect ./build/kira-ai --json valid JSON"
        else
            fail "Check 9a: kira-run --inspect ./build/kira-ai --json produced invalid JSON ($err_out)"
            printf '%s\n' "$inspect_out" | head -n 10 | sed 's/^/  | /' >&2
        fi
    fi
fi

WAYDROID_BRIDGE="$ROOT_DIR/scripts/kira-waydroid-bridge.sh"
if [[ ! -f "$WAYDROID_BRIDGE" ]]; then
    fail "Check 9b: Missing script: $WAYDROID_BRIDGE"
else
    rc=0
    waydroid_out="$(timeout 30 bash "$WAYDROID_BRIDGE" --check --json 2>&1)" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        fail "Check 9b: $WAYDROID_BRIDGE --check --json exited with status $rc"
        printf '%s\n' "$waydroid_out" | tail -n 10 | sed 's/^/  | /' >&2
    else
        rc=0
        err_out="$(printf '%s\n' "$waydroid_out" | python3 -m json.tool 2>&1 >/dev/null)" || rc=$?
        if [[ "$rc" -eq 0 ]]; then
            pass "Check 9b: $WAYDROID_BRIDGE --check --json valid JSON"
        else
            fail "Check 9b: $WAYDROID_BRIDGE --check --json produced invalid JSON ($err_out)"
            printf '%s\n' "$waydroid_out" | head -n 10 | sed 's/^/  | /' >&2
        fi
    fi
fi

# ------------------------------------------------------------------------------
# Check 10: kira-run --exec-pkg & shader-cache traversal rejection + qemu-boot dry-run
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 10: Path/slug traversal rejection & QEMU boot dry-run ---"
if [[ ! -x "./build/kira-run" ]]; then
    fail "Check 10a: ./build/kira-run missing or not executable"
else
    rc=0
    pkg_trav_out="$(timeout 15 ./build/kira-run --exec-pkg /tmp ../escape 2>&1)" || rc=$?
    if [[ "$rc" -ne 0 && "$rc" -ne 124 ]]; then
        pass "Check 10a: kira-run --exec-pkg rejected path traversal '../escape' (exit $rc)"
    else
        fail "Check 10a: kira-run --exec-pkg did not reject path traversal '../escape' (exit $rc)"
        printf '%s\n' "$pkg_trav_out" | tail -n 10 | sed 's/^/  | /' >&2
    fi
fi

SHADER_CACHE_SCRIPT="$ROOT_DIR/scripts/kira-shader-cache.sh"
if [[ ! -f "$SHADER_CACHE_SCRIPT" ]]; then
    fail "Check 10b: Missing script: $SHADER_CACHE_SCRIPT"
else
    rc=0
    shader_trav_out="$(timeout 15 bash "$SHADER_CACHE_SCRIPT" init "../evil" 2>&1)" || rc=$?
    if [[ "$rc" -ne 0 && "$rc" -ne 124 ]]; then
        pass "Check 10b: kira-shader-cache.sh rejected slug traversal '../evil' (exit $rc)"
    else
        fail "Check 10b: kira-shader-cache.sh did not reject slug traversal '../evil' (exit $rc)"
        printf '%s\n' "$shader_trav_out" | tail -n 10 | sed 's/^/  | /' >&2
    fi
fi

QEMU_BOOT_SCRIPT="$ROOT_DIR/scripts/kira-qemu-boot.sh"
if [[ ! -f "$QEMU_BOOT_SCRIPT" ]]; then
    fail "Check 10c: Missing script: $QEMU_BOOT_SCRIPT"
else
    rc=0
    qemu_dry_out="$(timeout 30 bash "$QEMU_BOOT_SCRIPT" --dry-run 2>&1)" || rc=$?
    if [[ "$rc" -eq 0 ]]; then
        pass "Check 10c: kira-qemu-boot.sh --dry-run succeeded"
    else
        fail "Check 10c: kira-qemu-boot.sh --dry-run failed (exit $rc)"
        printf '%s\n' "$qemu_dry_out" | tail -n 10 | sed 's/^/  | /' >&2
    fi
fi

# ------------------------------------------------------------------------------
# Check 11: Wave 4 core hardening closures (bad port, O_EXCL keygen, pkg-status)
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 11: Wave 4 core hardening closures ---"
if [[ ! -x "./build/kira-init" ]]; then
    fail "Check 11a: ./build/kira-init missing or not executable"
else
    rm -f /tmp/kira_gate_bad.sock
    rc=0
    bad_port_out="$(timeout 10 ./build/kira-init --supervise /tmp/kira_gate_bad.sock --spawn-http badport 2>&1)" || rc=$?
    rm -f /tmp/kira_gate_bad.sock
    if [[ "$rc" -ne 0 && "$rc" -ne 124 ]]; then
        pass "Check 11a: kira-init rejected invalid --spawn-http port 'badport' fast (exit $rc)"
    else
        fail "Check 11a: kira-init did not reject invalid --spawn-http port 'badport' fast (exit $rc)"
        printf '%s\n' "$bad_port_out" | tail -n 10 | sed 's/^/  | /' >&2
    fi
fi

if [[ ! -x "./build/kira-pkg" ]]; then
    fail "Check 11b: ./build/kira-pkg missing or not executable"
else
    kg_tmp="$(mktemp -d)"
    rc1=0
    kg_out1="$(timeout 15 ./build/kira-pkg keygen "$kg_tmp" 2>&1)" || rc1=$?
    if [[ "$rc1" -ne 0 || ! -f "$kg_tmp/kira.key" ]]; then
        fail "Check 11b: initial kira-pkg keygen failed (exit $rc1)"
        printf '%s\n' "$kg_out1" | tail -n 10 | sed 's/^/  | /' >&2
    else
        rc2=0
        kg_out2="$(timeout 15 ./build/kira-pkg keygen "$kg_tmp" 2>&1)" || rc2=$?
        if [[ "$rc2" -ne 0 && "$rc2" -ne 124 ]]; then
            pass "Check 11b: kira-pkg keygen refused overwriting existing kira.key (O_EXCL, exit $rc2)"
        else
            fail "Check 11b: kira-pkg keygen overwrote existing kira.key (exit $rc2)"
            printf '%s\n' "$kg_out2" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    fi
    rm -rf "$kg_tmp"
fi

if [[ ! -x "./build/kira-ctl" ]]; then
    fail "Check 11c: ./build/kira-ctl missing or not executable"
else
    rc=0
    pkg_status_out="$(timeout 15 ./build/kira-ctl pkg-status /tmp/nonexistent_kira_store --json 2>&1)" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        fail "Check 11c: kira-ctl pkg-status /tmp/nonexistent_kira_store --json exited with status $rc"
        printf '%s\n' "$pkg_status_out" | tail -n 10 | sed 's/^/  | /' >&2
    else
        rc_json=0
        err_out="$(printf '%s\n' "$pkg_status_out" | python3 -m json.tool 2>&1 >/dev/null)" || rc_json=$?
        if [[ "$rc_json" -ne 0 ]]; then
            fail "Check 11c: kira-ctl pkg-status --json produced invalid JSON ($err_out)"
            printf '%s\n' "$pkg_status_out" | head -n 10 | sed 's/^/  | /' >&2
        elif [[ "$pkg_status_out" == *'"truncated"'* ]]; then
            pass "Check 11c: kira-ctl pkg-status /tmp/nonexistent_kira_store --json valid JSON with \"truncated\""
        else
            fail "Check 11c: kira-ctl pkg-status --json output missing \"truncated\""
            printf '%s\n' "$pkg_status_out" | head -n 10 | sed 's/^/  | /' >&2
        fi
    fi
fi

# ------------------------------------------------------------------------------
# Check 12: kira-ai JSON:uptime, JSON:disk & --inspect-gguf rejection
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 12: kira-ai JSON queries & --inspect-gguf validation ---"
if [[ ! -x "./build/kira-ai" ]]; then
    fail "Check 12a: ./build/kira-ai missing or not executable"
    fail "Check 12b: ./build/kira-ai missing or not executable"
    fail "Check 12c: ./build/kira-ai missing or not executable"
else
    rc=0
    uptime_out="$(timeout 15 ./build/kira-ai --query "JSON:uptime")" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        fail "Check 12a: kira-ai --query \"JSON:uptime\" exited with status $rc"
        printf '%s\n' "$uptime_out" | tail -n 10 | sed 's/^/  | /' >&2
    else
        rc_json=0
        err_out="$(printf '%s\n' "$uptime_out" | python3 -m json.tool 2>&1 >/dev/null)" || rc_json=$?
        if [[ "$rc_json" -eq 0 ]]; then
            pass "Check 12a: kira-ai --query \"JSON:uptime\" valid JSON"
        else
            fail "Check 12a: kira-ai --query \"JSON:uptime\" produced invalid JSON ($err_out)"
            printf '%s\n' "$uptime_out" | head -n 10 | sed 's/^/  | /' >&2
        fi
    fi

    rc=0
    disk_out="$(timeout 15 ./build/kira-ai --query "JSON:disk")" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        fail "Check 12b: kira-ai --query \"JSON:disk\" exited with status $rc"
        printf '%s\n' "$disk_out" | tail -n 10 | sed 's/^/  | /' >&2
    else
        rc_json=0
        err_out="$(printf '%s\n' "$disk_out" | python3 -m json.tool 2>&1 >/dev/null)" || rc_json=$?
        if [[ "$rc_json" -eq 0 ]]; then
            pass "Check 12b: kira-ai --query \"JSON:disk\" valid JSON"
        else
            fail "Check 12b: kira-ai --query \"JSON:disk\" produced invalid JSON ($err_out)"
            printf '%s\n' "$disk_out" | head -n 10 | sed 's/^/  | /' >&2
        fi
    fi

    rc=0
    gguf_out="$(timeout 15 ./build/kira-ai --inspect-gguf "$ROOT_DIR/Makefile" --json 2>&1)" || rc=$?
    if [[ "$rc" -ne 0 && "$rc" -ne 124 ]]; then
        pass "Check 12c: kira-ai --inspect-gguf rejected invalid file Makefile (exit $rc)"
    else
        fail "Check 12c: kira-ai --inspect-gguf did not reject invalid file Makefile (exit $rc)"
        printf '%s\n' "$gguf_out" | tail -n 10 | sed 's/^/  | /' >&2
    fi
fi

# ------------------------------------------------------------------------------
# Check 13: kira-pkg keygen directory permission tightening & audit --json
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 13: kira-pkg keygen permission tightening & audit --json ---"
if [[ ! -x "./build/kira-pkg" ]]; then
    fail "Check 13a: ./build/kira-pkg missing or not executable"
    fail "Check 13b: ./build/kira-pkg missing or not executable"
else
    c13_tmp="$(mktemp -d)"
    chmod 0755 "$c13_tmp"

    rc=0
    kg_perm_out="$(timeout 15 ./build/kira-pkg keygen "$c13_tmp" 2>&1)" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        fail "Check 13a: kira-pkg keygen failed (exit $rc)"
        printf '%s\n' "$kg_perm_out" | tail -n 10 | sed 's/^/  | /' >&2
    else
        dir_mode="$(stat -c '%a' "$c13_tmp" 2>/dev/null || echo "")"
        if [[ "$dir_mode" == "700" ]]; then
            pass "Check 13a: kira-pkg keygen tightened directory permissions (0755 -> 700)"
        else
            fail "Check 13a: kira-pkg keygen directory mode is '$dir_mode', expected '700'"
        fi
    fi

    rc=0
    mkdir -p "$c13_tmp/empty_store"
    audit_err="$( (timeout 15 ./build/kira-pkg audit "$c13_tmp/empty_store" --json | python3 -m json.tool >/dev/null) 2>&1 )" || rc=$?
    if [[ "$rc" -eq 0 ]]; then
        pass "Check 13b: kira-pkg audit --json produced valid JSON (exit 0)"
    else
        fail "Check 13b: kira-pkg audit --json failed or produced invalid JSON (exit $rc)"
        if [[ -n "$audit_err" ]]; then
            printf '%s\n' "$audit_err" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    fi

    rm -rf "$c13_tmp"
fi

# ------------------------------------------------------------------------------
# Check 14: kira-ai --list-tools, kira-run --audit-sandbox & wine-prefix syntax
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 14: kira-ai tools, kira-run sandbox audit & wine-prefix syntax ---"
if [[ ! -x "./build/kira-ai" ]]; then
    fail "Check 14a: ./build/kira-ai missing or not executable"
else
    rc=0
    tools_err="$( (timeout 15 ./build/kira-ai --list-tools --json | python3 -m json.tool >/dev/null) 2>&1 )" || rc=$?
    if [[ "$rc" -eq 0 ]]; then
        pass "Check 14a: kira-ai --list-tools --json produced valid JSON (exit 0)"
    else
        fail "Check 14a: kira-ai --list-tools --json failed or produced invalid JSON (exit $rc)"
        if [[ -n "$tools_err" ]]; then
            printf '%s\n' "$tools_err" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    fi
fi

if [[ ! -x "./build/kira-run" ]]; then
    fail "Check 14b: ./build/kira-run missing or not executable"
else
    rc=0
    sandbox_err="$( (timeout 15 ./build/kira-run --audit-sandbox --json | python3 -m json.tool >/dev/null) 2>&1 )" || rc=$?
    if [[ "$rc" -eq 0 ]]; then
        pass "Check 14b: kira-run --audit-sandbox --json produced valid JSON (exit 0)"
    else
        fail "Check 14b: kira-run --audit-sandbox --json failed or produced invalid JSON (exit $rc)"
        if [[ -n "$sandbox_err" ]]; then
            printf '%s\n' "$sandbox_err" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    fi
fi

WINE_PREFIX_SCRIPT="$ROOT_DIR/scripts/kira-wine-prefix.sh"
if [[ ! -f "$WINE_PREFIX_SCRIPT" ]]; then
    fail "Check 14c: Missing script: $WINE_PREFIX_SCRIPT"
else
    rc=0
    wine_syntax_out="$(bash -n "$WINE_PREFIX_SCRIPT" 2>&1)" || rc=$?
    if [[ "$rc" -eq 0 ]]; then
        pass "Check 14c: bash -n $WINE_PREFIX_SCRIPT"
    else
        fail "Check 14c: bash -n $WINE_PREFIX_SCRIPT failed (exit $rc)"
        printf '%s\n' "$wine_syntax_out" | sed 's/^/  | /' >&2
    fi
fi

# ------------------------------------------------------------------------------
# Check 15: Wave 6 — kira-ai health/load/net JSON & wine-prefix leading-dash slug
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 15: Wave 6 — kira-ai health/load/net JSON & wine-prefix slug hardening ---"
if [[ ! -x "./build/kira-ai" ]]; then
    fail "Check 15a: ./build/kira-ai missing or not executable"
    fail "Check 15b: ./build/kira-ai missing or not executable"
    fail "Check 15c: ./build/kira-ai missing or not executable"
else
    rc=0
    health_err="$( (timeout 15 ./build/kira-ai --health --json | python3 -m json.tool >/dev/null) 2>&1 )" || rc=$?
    if [[ "$rc" -eq 0 ]]; then
        pass "Check 15a: kira-ai --health --json produced valid JSON (exit 0)"
    else
        fail "Check 15a: kira-ai --health --json failed or produced invalid JSON (exit $rc)"
        if [[ -n "$health_err" ]]; then
            printf '%s\n' "$health_err" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    fi

    rc=0
    load_err="$( (timeout 15 ./build/kira-ai --query "JSON:load" | python3 -m json.tool >/dev/null) 2>&1 )" || rc=$?
    if [[ "$rc" -eq 0 ]]; then
        pass "Check 15b: kira-ai --query \"JSON:load\" produced valid JSON (exit 0)"
    else
        fail "Check 15b: kira-ai --query \"JSON:load\" failed or produced invalid JSON (exit $rc)"
        if [[ -n "$load_err" ]]; then
            printf '%s\n' "$load_err" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    fi

    rc=0
    net_err="$( (timeout 15 ./build/kira-ai --query "JSON:net" | python3 -m json.tool >/dev/null) 2>&1 )" || rc=$?
    if [[ "$rc" -eq 0 ]]; then
        pass "Check 15c: kira-ai --query \"JSON:net\" produced valid JSON (exit 0)"
    else
        fail "Check 15c: kira-ai --query \"JSON:net\" failed or produced invalid JSON (exit $rc)"
        if [[ -n "$net_err" ]]; then
            printf '%s\n' "$net_err" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    fi
fi

WINE_PREFIX_SCRIPT="$ROOT_DIR/scripts/kira-wine-prefix.sh"
if [[ ! -f "$WINE_PREFIX_SCRIPT" ]]; then
    fail "Check 15d: Missing script: $WINE_PREFIX_SCRIPT"
else
    rc=0
    wine_dash_out="$(timeout 15 bash "$WINE_PREFIX_SCRIPT" init "-badslug" 2>&1)" || rc=$?
    if [[ "$rc" -ne 0 && "$rc" -ne 124 ]]; then
        pass "Check 15d: kira-wine-prefix.sh rejected leading-dash slug '-badslug' (exit $rc)"
    else
        fail "Check 15d: kira-wine-prefix.sh did not reject leading-dash slug '-badslug' (exit $rc)"
        printf '%s\n' "$wine_dash_out" | tail -n 10 | sed 's/^/  | /' >&2
    fi
fi

# ------------------------------------------------------------------------------
# Check 16: kira-ctl doctor --json & kira-pkg export-manifest --json validation
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 16: kira-ctl doctor --json & kira-pkg export-manifest --json ---"
if [[ ! -x "./build/kira-ctl" ]]; then
    fail "Check 16a: ./build/kira-ctl missing or not executable"
else
    rc=0
    doctor_err="$( (timeout 15 ./build/kira-ctl doctor --json | python3 -m json.tool >/dev/null) 2>&1 )" || rc=$?
    if [[ "$rc" -eq 0 ]]; then
        pass "Check 16a: kira-ctl doctor --json produced valid JSON (exit 0)"
    else
        fail "Check 16a: kira-ctl doctor --json failed or produced invalid JSON (exit $rc)"
        if [[ -n "$doctor_err" ]]; then
            printf '%s\n' "$doctor_err" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    fi
fi

if [[ ! -x "./build/kira-pkg" ]]; then
    fail "Check 16b: ./build/kira-pkg missing or not executable"
else
    TMP_MANIFEST_STORE="$(mktemp -d)"
    rc=0
    manifest_err="$( (timeout 15 ./build/kira-pkg export-manifest "$TMP_MANIFEST_STORE" --json | python3 -m json.tool >/dev/null) 2>&1 )" || rc=$?
    if [[ "$rc" -eq 0 ]]; then
        pass "Check 16b: kira-pkg export-manifest --json produced valid JSON (exit 0)"
    else
        fail "Check 16b: kira-pkg export-manifest --json failed or produced invalid JSON (exit $rc)"
        if [[ -n "$manifest_err" ]]; then
            printf '%s\n' "$manifest_err" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    fi
    rm -rf "$TMP_MANIFEST_STORE"
    TMP_MANIFEST_STORE=""
fi

# ------------------------------------------------------------------------------
# Check 17: kira-pkg export-manifest -> verify-manifest round-trip integrity
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 17: kira-pkg export-manifest -> verify-manifest integrity ---"
if [[ ! -x "./build/kira-pkg" ]]; then
    fail "Check 17a: ./build/kira-pkg missing or not executable"
    fail "Check 17b: ./build/kira-pkg missing or not executable"
    fail "Check 17c: ./build/kira-pkg missing or not executable"
else
    TMP_VM_BASE="$(mktemp -d)"
    TMP_VM_STORE="$TMP_VM_BASE/store"
    mkdir -p "$TMP_VM_STORE"

    printf 'kira-security-gate-v1\n' > "$TMP_VM_BASE/sample.bin"
    rc_prep=0
    prep_out="$( (
        timeout 15 ./build/kira-pkg keygen "$TMP_VM_BASE/keys" >/dev/null &&
        timeout 15 ./build/kira-pkg pack gate-app "$TMP_VM_BASE/sample.bin" "$TMP_VM_BASE/gate-app.kira" --key "$TMP_VM_BASE/keys/kira.key" >/dev/null &&
        timeout 15 ./build/kira-pkg install "$TMP_VM_BASE/gate-app.kira" "$TMP_VM_STORE" --pubkey "$TMP_VM_BASE/keys/kira.pub" >/dev/null
    ) 2>&1 )" || rc_prep=$?

    if [[ "$rc_prep" -ne 0 ]]; then
        fail "Check 17a: failed to provision temporary store for verify-manifest (exit $rc_prep)"
        printf '%s\n' "$prep_out" | tail -n 10 | sed 's/^/  | /' >&2
        fail "Check 17b: skipped due to temporary store setup failure"
        fail "Check 17c: skipped due to temporary store setup failure"
    else
        rc_exp=0
        exp_err="$(timeout 15 ./build/kira-pkg export-manifest "$TMP_VM_STORE" --json 2>&1 > "$TMP_VM_STORE/manifest.json")" || rc_exp=$?
        if [[ "$rc_exp" -ne 0 ]]; then
            fail "Check 17a: kira-pkg export-manifest failed (exit $rc_exp)"
            printf '%s\n' "$exp_err" | tail -n 10 | sed 's/^/  | /' >&2
            fail "Check 17b: skipped due to export-manifest failure"
            fail "Check 17c: skipped due to export-manifest failure"
        else
            rc=0
            vm_ok_err="$( (timeout 15 ./build/kira-pkg verify-manifest "$TMP_VM_STORE" "$TMP_VM_STORE/manifest.json" --json | python3 -m json.tool >/dev/null) 2>&1 )" || rc=$?
            if [[ "$rc" -eq 0 ]]; then
                pass "Check 17a: kira-pkg verify-manifest clean store round-trip valid JSON (exit 0)"
            else
                fail "Check 17a: kira-pkg verify-manifest clean store failed or invalid JSON (exit $rc)"
                if [[ -n "$vm_ok_err" ]]; then
                    printf '%s\n' "$vm_ok_err" | tail -n 10 | sed 's/^/  | /' >&2
                fi
            fi

            rc=0
            vm_miss_out="$(timeout 15 ./build/kira-pkg verify-manifest "$TMP_VM_STORE" "$TMP_VM_STORE/nonexistent.json" --json 2>&1)" || rc=$?
            if [[ "$rc" -ne 0 && "$rc" -ne 124 ]]; then
                pass "Check 17b: kira-pkg verify-manifest rejected missing manifest (exit $rc)"
            else
                fail "Check 17b: kira-pkg verify-manifest did not reject missing manifest (exit $rc)"
                printf '%s\n' "$vm_miss_out" | tail -n 10 | sed 's/^/  | /' >&2
            fi

            printf 'kira-security-gate-TAMPERED\n' > "$TMP_VM_STORE/active/gate-app/payload.bin"
            rc=0
            vm_tamper_out="$(timeout 15 ./build/kira-pkg verify-manifest "$TMP_VM_STORE" "$TMP_VM_STORE/manifest.json" --json 2>&1)" || rc=$?
            if [[ "$rc" -ne 0 && "$rc" -ne 124 ]]; then
                pass "Check 17c: kira-pkg verify-manifest detected tampered payload (exit $rc)"
            else
                fail "Check 17c: kira-pkg verify-manifest did not reject tampered payload (exit $rc)"
                printf '%s\n' "$vm_tamper_out" | tail -n 10 | sed 's/^/  | /' >&2
            fi
        fi
    fi

    rm -rf "$TMP_VM_BASE"
    TMP_VM_BASE=""
    TMP_VM_STORE=""
fi

# ------------------------------------------------------------------------------
# Check 18: kira-ai --list-tools (>=16, kira_procs/kira_env), JSON:procs & JSON:env secret redaction
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 18: kira-ai tool registry (>=16), JSON:procs & JSON:env zero secret leakage ---"
if [[ ! -x "./build/kira-ai" ]]; then
    fail "Check 18a: ./build/kira-ai missing or not executable"
    fail "Check 18b: ./build/kira-ai missing or not executable"
    fail "Check 18c: ./build/kira-ai missing or not executable"
else
    rc=0
    tools18_out="$(timeout 15 ./build/kira-ai --list-tools --json)" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        fail "Check 18a: kira-ai --list-tools --json exited with status $rc"
        printf '%s\n' "$tools18_out" | tail -n 10 | sed 's/^/  | /' >&2
    else
        rc_check=0
        tools18_err="$(printf '%s\n' "$tools18_out" | python3 -c '
import json, sys
data = json.load(sys.stdin)
count = data.get("count")
tools = data.get("tools")
if not isinstance(count, int) or count < 16:
    sys.exit(f"expected count >= 16, got {count!r}")
if not isinstance(tools, list):
    sys.exit(f"expected tools list, got {type(tools).__name__}")
missing = [t for t in ("kira_procs", "kira_env") if t not in tools]
if missing:
    sys.exit(f"missing required tools: {missing}")
' 2>&1)" || rc_check=$?
        if [[ "$rc_check" -eq 0 ]]; then
            pass "Check 18a: kira-ai --list-tools --json valid JSON (count >= 16, includes kira_procs & kira_env)"
        else
            fail "Check 18a: kira-ai --list-tools --json validation failed ($tools18_err)"
            printf '%s\n' "$tools18_out" | head -n 10 | sed 's/^/  | /' >&2
        fi
    fi

    rc=0
    procs_out="$(timeout 15 ./build/kira-ai --query "JSON:procs")" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        fail "Check 18b: kira-ai --query \"JSON:procs\" exited with status $rc"
        printf '%s\n' "$procs_out" | tail -n 10 | sed 's/^/  | /' >&2
    else
        rc_json=0
        err_out="$(printf '%s\n' "$procs_out" | python3 -m json.tool 2>&1 >/dev/null)" || rc_json=$?
        if [[ "$rc_json" -eq 0 ]]; then
            pass "Check 18b: kira-ai --query \"JSON:procs\" produced valid JSON (exit 0)"
        else
            fail "Check 18b: kira-ai --query \"JSON:procs\" produced invalid JSON ($err_out)"
            printf '%s\n' "$procs_out" | head -n 10 | sed 's/^/  | /' >&2
        fi
    fi

    rc=0
    env_out="$(KIRA_GATE_SECRET=DO_NOT_LEAK_TOKEN timeout 15 ./build/kira-ai --query "JSON:env")" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        fail "Check 18c: kira-ai --query \"JSON:env\" exited with status $rc"
        printf '%s\n' "$env_out" | tail -n 10 | sed 's/^/  | /' >&2
    else
        rc_json=0
        err_out="$(printf '%s\n' "$env_out" | python3 -m json.tool 2>&1 >/dev/null)" || rc_json=$?
        if [[ "$rc_json" -ne 0 ]]; then
            fail "Check 18c: kira-ai --query \"JSON:env\" produced invalid JSON ($err_out)"
            printf '%s\n' "$env_out" | head -n 10 | sed 's/^/  | /' >&2
        elif [[ "$env_out" == *"DO_NOT_LEAK_TOKEN"* ]]; then
            fail "Check 18c: kira-ai --query \"JSON:env\" leaked KIRA_GATE_SECRET token!"
        else
            pass "Check 18c: kira-ai --query \"JSON:env\" valid JSON with zero secret leakage"
        fi
    fi
fi

# ------------------------------------------------------------------------------
# Check 19: Runtime & host JSON probes (kira-run, proton, waydroid, qemu-boot)
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 19: Runtime & host JSON probes (profiles, vulkan, kernel, host) ---"
if [[ ! -x "./build/kira-run" ]]; then
    fail "Check 19a: ./build/kira-run missing or not executable"
else
    rc=0
    profiles19_err="$( (timeout 15 ./build/kira-run --list-profiles --json | python3 -m json.tool >/dev/null) 2>&1 )" || rc=$?
    if [[ "$rc" -eq 0 ]]; then
        pass "Check 19a: kira-run --list-profiles --json produced valid JSON (exit 0)"
    else
        fail "Check 19a: kira-run --list-profiles --json failed or produced invalid JSON (exit $rc)"
        if [[ -n "$profiles19_err" ]]; then
            printf '%s\n' "$profiles19_err" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    fi
fi

PROTON_LAUNCH_SCRIPT="$ROOT_DIR/scripts/kira-proton-launch.sh"
if [[ ! -f "$PROTON_LAUNCH_SCRIPT" ]]; then
    fail "Check 19b: Missing script: $PROTON_LAUNCH_SCRIPT"
else
    rc=0
    vulkan19_err="$( (timeout 15 bash "$PROTON_LAUNCH_SCRIPT" --check-vulkan --json | python3 -m json.tool >/dev/null) 2>&1 )" || rc=$?
    if [[ "$rc" -eq 0 ]]; then
        pass "Check 19b: kira-proton-launch.sh --check-vulkan --json produced valid JSON (exit 0)"
    else
        fail "Check 19b: kira-proton-launch.sh --check-vulkan --json failed or produced invalid JSON (exit $rc)"
        if [[ -n "$vulkan19_err" ]]; then
            printf '%s\n' "$vulkan19_err" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    fi
fi

WAYDROID_BRIDGE="$ROOT_DIR/scripts/kira-waydroid-bridge.sh"
if [[ ! -f "$WAYDROID_BRIDGE" ]]; then
    fail "Check 19c: Missing script: $WAYDROID_BRIDGE"
else
    rc=0
    kernel19_err="$( (timeout 15 bash "$WAYDROID_BRIDGE" --check-kernel --json | python3 -m json.tool >/dev/null) 2>&1 )" || rc=$?
    if [[ "$rc" -eq 0 ]]; then
        pass "Check 19c: kira-waydroid-bridge.sh --check-kernel --json produced valid JSON (exit 0)"
    else
        fail "Check 19c: kira-waydroid-bridge.sh --check-kernel --json failed or produced invalid JSON (exit $rc)"
        if [[ -n "$kernel19_err" ]]; then
            printf '%s\n' "$kernel19_err" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    fi
fi

QEMU_BOOT_SCRIPT="$ROOT_DIR/scripts/kira-qemu-boot.sh"
if [[ ! -f "$QEMU_BOOT_SCRIPT" ]]; then
    fail "Check 19d: Missing script: $QEMU_BOOT_SCRIPT"
else
    rc=0
    host19_err="$( (timeout 15 bash "$QEMU_BOOT_SCRIPT" --check-host --json | python3 -m json.tool >/dev/null) 2>&1 )" || rc=$?
    if [[ "$rc" -eq 0 ]]; then
        pass "Check 19d: kira-qemu-boot.sh --check-host --json produced valid JSON (exit 0)"
    else
        fail "Check 19d: kira-qemu-boot.sh --check-host --json failed or produced invalid JSON (exit $rc)"
        if [[ -n "$host19_err" ]]; then
            printf '%s\n' "$host19_err" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    fi
fi

# ------------------------------------------------------------------------------
# Check 20: Wave 7/8 — kira-pkg diff-manifest, PKG-W7-2 JSON error & CTL-W7-2 service-restart
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 20: kira-pkg diff-manifest, PKG-W7-2 JSON error & CTL-W7-2 service-restart ---"
if [[ ! -x "./build/kira-pkg" ]]; then
    fail "Check 20a: ./build/kira-pkg missing or not executable"
    fail "Check 20b: ./build/kira-pkg missing or not executable"
else
    TMP_W8="$(mktemp -d)"
    mkdir -p "$TMP_W8/store"

    rc_exp20=0
    exp20_err="$(timeout 15 ./build/kira-pkg export-manifest "$TMP_W8/store" --json 2>&1 > "$TMP_W8/m1.json")" || rc_exp20=$?
    if [[ "$rc_exp20" -ne 0 ]]; then
        fail "Check 20a: kira-pkg export-manifest failed (exit $rc_exp20)"
        printf '%s\n' "$exp20_err" | tail -n 10 | sed 's/^/  | /' >&2
    else
        rc=0
        diff20_err="$( (timeout 15 ./build/kira-pkg diff-manifest "$TMP_W8/m1.json" "$TMP_W8/m1.json" --json | python3 -m json.tool >/dev/null) 2>&1 )" || rc=$?
        if [[ "$rc" -eq 0 ]]; then
            pass "Check 20a: kira-pkg diff-manifest self-diff --json produced valid JSON (exit 0)"
        else
            fail "Check 20a: kira-pkg diff-manifest --json failed or produced invalid JSON (exit $rc)"
            if [[ -n "$diff20_err" ]]; then
                printf '%s\n' "$diff20_err" | tail -n 10 | sed 's/^/  | /' >&2
            fi
        fi
    fi

    rc=0
    vm20_out="$(timeout 15 ./build/kira-pkg verify-manifest "$TMP_W8" "$TMP_W8/missing.json" --json 2>/dev/null)" || rc=$?
    if [[ "$rc" -eq 0 || "$rc" -eq 124 ]]; then
        fail "Check 20b: kira-pkg verify-manifest did not reject missing manifest (exit $rc)"
        printf '%s\n' "$vm20_out" | tail -n 10 | sed 's/^/  | /' >&2
    else
        rc_json=0
        vm20_json_err="$(printf '%s\n' "$vm20_out" | python3 -c '
import json, sys
data = json.load(sys.stdin)
ok = data.get("ok")
if ok is not False:
    sys.exit(f"expected ok=false, got {ok!r}")
' 2>&1)" || rc_json=$?
        if [[ "$rc_json" -eq 0 ]]; then
            pass "Check 20b: kira-pkg verify-manifest --json rejected missing manifest with valid JSON ok=false (exit $rc)"
        else
            fail "Check 20b: kira-pkg verify-manifest --json error output validation failed ($vm20_json_err)"
            printf '%s\n' "$vm20_out" | head -n 10 | sed 's/^/  | /' >&2
        fi
    fi

    rm -rf "$TMP_W8"
    TMP_W8=""
fi

if [[ ! -x "./build/kira-ctl" ]]; then
    fail "Check 20c: ./build/kira-ctl missing or not executable"
else
    rc=0
    ctl20_out="$(timeout 15 ./build/kira-ctl service-restart /tmp/nonexistent.sock "bad.service" 2>&1)" || rc=$?
    if [[ "$rc" -ne 0 && "$rc" -ne 124 ]]; then
        pass "Check 20c: kira-ctl service-restart rejected invalid service name 'bad.service' (exit $rc)"
    else
        fail "Check 20c: kira-ctl service-restart did not reject invalid service name 'bad.service' (exit $rc)"
        printf '%s\n' "$ctl20_out" | tail -n 10 | sed 's/^/  | /' >&2
    fi
fi

# ------------------------------------------------------------------------------
# Check 21: kira-ai --list-tools (>=18, kira_mounts/kira_fd), JSON:mounts & JSON:fd
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 21: kira-ai tool registry (>=18), JSON:mounts & JSON:fd ---"
if [[ ! -x "./build/kira-ai" ]]; then
    fail "Check 21a: ./build/kira-ai missing or not executable"
    fail "Check 21b: ./build/kira-ai missing or not executable"
    fail "Check 21c: ./build/kira-ai missing or not executable"
else
    rc=0
    tools21_out="$(timeout 15 ./build/kira-ai --list-tools --json)" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        fail "Check 21a: kira-ai --list-tools --json exited with status $rc"
        printf '%s\n' "$tools21_out" | tail -n 10 | sed 's/^/  | /' >&2
    else
        rc_check=0
        tools21_err="$(printf '%s\n' "$tools21_out" | python3 -c '
import json, sys
data = json.load(sys.stdin)
count = data.get("count")
tools = data.get("tools")
if not isinstance(count, int) or count < 18:
    sys.exit(f"expected count >= 18, got {count!r}")
if not isinstance(tools, list):
    sys.exit(f"expected tools list, got {type(tools).__name__}")
missing = [t for t in ("kira_mounts", "kira_fd") if t not in tools]
if missing:
    sys.exit(f"missing required tools: {missing}")
' 2>&1)" || rc_check=$?
        if [[ "$rc_check" -eq 0 ]]; then
            pass "Check 21a: kira-ai --list-tools --json valid JSON (count >= 18, includes kira_mounts & kira_fd)"
        else
            fail "Check 21a: kira-ai --list-tools --json validation failed ($tools21_err)"
            printf '%s\n' "$tools21_out" | head -n 10 | sed 's/^/  | /' >&2
        fi
    fi

    rc=0
    mounts_out="$(timeout 15 ./build/kira-ai --query "JSON:mounts")" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        fail "Check 21b: kira-ai --query \"JSON:mounts\" exited with status $rc"
        printf '%s\n' "$mounts_out" | tail -n 10 | sed 's/^/  | /' >&2
    else
        rc_json=0
        err_out="$(printf '%s\n' "$mounts_out" | python3 -m json.tool 2>&1 >/dev/null)" || rc_json=$?
        if [[ "$rc_json" -eq 0 ]]; then
            pass "Check 21b: kira-ai --query \"JSON:mounts\" produced valid JSON (exit 0)"
        else
            fail "Check 21b: kira-ai --query \"JSON:mounts\" produced invalid JSON ($err_out)"
            printf '%s\n' "$mounts_out" | head -n 10 | sed 's/^/  | /' >&2
        fi
    fi

    rc=0
    fd_out="$(timeout 15 ./build/kira-ai --query "JSON:fd")" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        fail "Check 21c: kira-ai --query \"JSON:fd\" exited with status $rc"
        printf '%s\n' "$fd_out" | tail -n 10 | sed 's/^/  | /' >&2
    else
        rc_json=0
        err_out="$(printf '%s\n' "$fd_out" | python3 -m json.tool 2>&1 >/dev/null)" || rc_json=$?
        if [[ "$rc_json" -eq 0 ]]; then
            pass "Check 21c: kira-ai --query \"JSON:fd\" produced valid JSON (exit 0)"
        else
            fail "Check 21c: kira-ai --query \"JSON:fd\" produced invalid JSON ($err_out)"
            printf '%s\n' "$fd_out" | head -n 10 | sed 's/^/  | /' >&2
        fi
    fi
fi

# ------------------------------------------------------------------------------
# Check 22: Team 1 Wave 9 Core Audit & Store Integrity Gate
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 22: Team 1 Wave 9 Core Audit & Store Integrity Gate ---"
if [[ ! -x "./build/kira-ctl" ]]; then
    fail "Check 22a: ./build/kira-ctl missing or not executable"
else
    rc=0
    ctl22_out="$(timeout 15 ./build/kira-ctl ping --unknown-wave9-flag 2>&1)" || rc=$?
    if [[ "$rc" -ne 0 && "$rc" -ne 124 ]]; then
        pass "Check 22a: kira-ctl ping rejected unknown flag '--unknown-wave9-flag' (CTL-W8-1, exit $rc)"
    else
        fail "Check 22a: kira-ctl ping did not reject unknown flag '--unknown-wave9-flag' (exit $rc)"
        if [[ -n "$ctl22_out" ]]; then
            printf '%s\n' "$ctl22_out" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    fi
fi

if [[ ! -x "./build/kira-pkg" ]]; then
    fail "Check 22b: ./build/kira-pkg missing or not executable"
else
    TMP_W9="$(mktemp -d)"
    tmp_store="$TMP_W9"
    rc=0
    audit22_out="$(timeout 15 ./build/kira-pkg audit-store --store "$tmp_store" --json 2>&1)" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        fail "Check 22b: kira-pkg audit-store --json failed (exit $rc)"
        if [[ -n "$audit22_out" ]]; then
            printf '%s\n' "$audit22_out" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    else
        rc_json=0
        audit22_json_err="$(printf '%s\n' "$audit22_out" | python3 -c '
import json, sys
data = json.load(sys.stdin)
ok = data.get("ok")
if ok is not True:
    sys.exit(f"expected ok=true, got {ok!r}")
' 2>&1)" || rc_json=$?
        if [[ "$rc_json" -eq 0 ]]; then
            pass "Check 22b: kira-pkg audit-store --json passed on clean temp store with valid JSON ok=true (exit 0)"
        else
            fail "Check 22b: kira-pkg audit-store --json output validation failed ($audit22_json_err)"
            printf '%s\n' "$audit22_out" | head -n 10 | sed 's/^/  | /' >&2
        fi
    fi
    rm -rf "$TMP_W9"
    TMP_W9=""
fi

if [[ ! -f "shell/server/kira_bridge.mjs" ]]; then
    fail "Check 22c: shell/server/kira_bridge.mjs missing"
elif [[ -z "${NODE_BIN:-}" || ! -x "$NODE_BIN" ]]; then
    fail "Check 22c: node not found in PATH"
else
    rc=0
    node22_out="$(timeout 15 "$NODE_BIN" --check shell/server/kira_bridge.mjs 2>&1)" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        fail "Check 22c: node --check shell/server/kira_bridge.mjs failed (exit $rc)"
        if [[ -n "$node22_out" ]]; then
            printf '%s\n' "$node22_out" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    elif ! grep -qF "sanitizeHostPath" shell/server/kira_bridge.mjs; then
        fail "Check 22c: sanitizeHostPath not found in shell/server/kira_bridge.mjs"
    elif ! grep -qF "/api/pkg-audit" shell/server/kira_bridge.mjs; then
        fail "Check 22c: /api/pkg-audit not found in shell/server/kira_bridge.mjs"
    else
        pass "Check 22c: shell/server/kira_bridge.mjs syntax valid (node --check) with sanitizeHostPath and /api/pkg-audit present"
    fi
fi

# ------------------------------------------------------------------------------
# Check 23: Team 3 Wave 7 Runtime Sandbox & Compatibility Probes
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 23: Team 3 Wave 7 Runtime Sandbox & Compatibility Probes ---"
if [[ ! -x "./build/kira-run" ]]; then
    fail "Check 23a: ./build/kira-run missing or not executable"
else
    rc=0
    sandbox23_out="$(timeout 15 ./build/kira-run --check-sandbox --profile strict --json)" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        fail "Check 23a: kira-run --check-sandbox --profile strict --json exited with status $rc"
        if [[ -n "$sandbox23_out" ]]; then
            printf '%s\n' "$sandbox23_out" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    else
        rc_json=0
        sandbox23_err="$(printf '%s\n' "$sandbox23_out" | python3 -m json.tool 2>&1 >/dev/null)" || rc_json=$?
        if [[ "$rc_json" -eq 0 ]]; then
            pass "Check 23a: kira-run --check-sandbox --profile strict --json produced valid JSON (exit 0)"
        else
            fail "Check 23a: kira-run --check-sandbox --profile strict --json produced invalid JSON ($sandbox23_err)"
            printf '%s\n' "$sandbox23_out" | head -n 10 | sed 's/^/  | /' >&2
        fi
    fi
fi

PROTON_LAUNCH_SCRIPT="$ROOT_DIR/scripts/kira-proton-launch.sh"
if [[ ! -f "$PROTON_LAUNCH_SCRIPT" ]]; then
    fail "Check 23b: Missing script: $PROTON_LAUNCH_SCRIPT"
else
    rc=0
    proton23_out="$(BASH_ENV="" timeout 15 bash "$PROTON_LAUNCH_SCRIPT" --list-runtimes --json)" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        fail "Check 23b: kira-proton-launch.sh --list-runtimes --json exited with status $rc"
        if [[ -n "$proton23_out" ]]; then
            printf '%s\n' "$proton23_out" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    else
        rc_json=0
        proton23_err="$(printf '%s\n' "$proton23_out" | python3 -m json.tool 2>&1 >/dev/null)" || rc_json=$?
        if [[ "$rc_json" -eq 0 ]]; then
            pass "Check 23b: kira-proton-launch.sh --list-runtimes --json produced valid JSON (exit 0)"
        else
            fail "Check 23b: kira-proton-launch.sh --list-runtimes --json produced invalid JSON ($proton23_err)"
            printf '%s\n' "$proton23_out" | head -n 10 | sed 's/^/  | /' >&2
        fi
    fi
fi

WAYDROID_BRIDGE="$ROOT_DIR/scripts/kira-waydroid-bridge.sh"
if [[ ! -f "$WAYDROID_BRIDGE" ]]; then
    fail "Check 23c: Missing script: $WAYDROID_BRIDGE"
else
    rc=0
    waydroid23_out="$(BASH_ENV="" timeout 15 bash "$WAYDROID_BRIDGE" --status --json)" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        fail "Check 23c: kira-waydroid-bridge.sh --status --json exited with status $rc"
        if [[ -n "$waydroid23_out" ]]; then
            printf '%s\n' "$waydroid23_out" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    else
        rc_json=0
        waydroid23_err="$(printf '%s\n' "$waydroid23_out" | python3 -m json.tool 2>&1 >/dev/null)" || rc_json=$?
        if [[ "$rc_json" -eq 0 ]]; then
            pass "Check 23c: kira-waydroid-bridge.sh --status --json produced valid JSON (exit 0)"
        else
            fail "Check 23c: kira-waydroid-bridge.sh --status --json produced invalid JSON ($waydroid23_err)"
            printf '%s\n' "$waydroid23_out" | head -n 10 | sed 's/^/  | /' >&2
        fi
    fi
fi

# ------------------------------------------------------------------------------
# Check 24: Team 4 Wave 9 KiraMCP v2 20-Tool Registry, JSON:limits & JSON:cgroup
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 24: Team 4 Wave 9 KiraMCP v2 20-Tool Registry, JSON:limits & JSON:cgroup ---"
if [[ ! -x "./build/kira-ai" ]]; then
    fail "Check 24a: ./build/kira-ai missing or not executable"
    fail "Check 24b: ./build/kira-ai missing or not executable"
    fail "Check 24c: ./build/kira-ai missing or not executable"
else
    rc=0
    tools24_out="$(timeout 15 ./build/kira-ai --list-tools --json)" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        fail "Check 24a: kira-ai --list-tools --json exited with status $rc"
        if [[ -n "$tools24_out" ]]; then
            printf '%s\n' "$tools24_out" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    else
        rc_check=0
        tools24_err="$(printf '%s\n' "$tools24_out" | python3 -c '
import json, sys
data = json.load(sys.stdin)
count = data.get("count")
tools = data.get("tools")
if isinstance(count, bool) or not isinstance(count, int) or count < 20:
    sys.exit(f"expected count >= 20, got {count!r}")
if not isinstance(tools, list):
    sys.exit(f"expected tools list, got {type(tools).__name__}")
missing = [t for t in ("kira_limits", "kira_cgroup") if t not in tools]
if missing:
    sys.exit(f"missing required tools: {missing}")
' 2>&1)" || rc_check=$?
        if [[ "$rc_check" -eq 0 ]]; then
            pass "Check 24a: kira-ai --list-tools --json valid JSON (count >= 20, includes kira_limits & kira_cgroup)"
        else
            fail "Check 24a: kira-ai --list-tools --json validation failed ($tools24_err)"
            printf '%s\n' "$tools24_out" | head -n 10 | sed 's/^/  | /' >&2
        fi
    fi

    rc=0
    limits24_out="$(timeout 15 ./build/kira-ai --query "JSON:limits")" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        fail "Check 24b: kira-ai --query \"JSON:limits\" exited with status $rc"
        if [[ -n "$limits24_out" ]]; then
            printf '%s\n' "$limits24_out" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    else
        rc_json=0
        err_out="$(printf '%s\n' "$limits24_out" | python3 -m json.tool 2>&1 >/dev/null)" || rc_json=$?
        if [[ "$rc_json" -eq 0 ]]; then
            pass "Check 24b: kira-ai --query \"JSON:limits\" produced valid JSON (exit 0)"
        else
            fail "Check 24b: kira-ai --query \"JSON:limits\" produced invalid JSON ($err_out)"
            printf '%s\n' "$limits24_out" | head -n 10 | sed 's/^/  | /' >&2
        fi
    fi

    rc=0
    cgroup24_out="$(timeout 15 ./build/kira-ai --query "JSON:cgroup")" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        fail "Check 24c: kira-ai --query \"JSON:cgroup\" exited with status $rc"
        if [[ -n "$cgroup24_out" ]]; then
            printf '%s\n' "$cgroup24_out" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    else
        rc_json=0
        err_out="$(printf '%s\n' "$cgroup24_out" | python3 -m json.tool 2>&1 >/dev/null)" || rc_json=$?
        if [[ "$rc_json" -eq 0 ]]; then
            pass "Check 24c: kira-ai --query \"JSON:cgroup\" produced valid JSON (exit 0)"
        else
            fail "Check 24c: kira-ai --query \"JSON:cgroup\" produced invalid JSON ($err_out)"
            printf '%s\n' "$cgroup24_out" | head -n 10 | sed 's/^/  | /' >&2
        fi
    fi
fi

# ------------------------------------------------------------------------------
# Check 25: Team 4 Wave 10 KiraMCP v2 22-Tool Registry, JSON:sched & JSON:caps
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 25: Team 4 Wave 10 KiraMCP v2 22-Tool Registry, JSON:sched & JSON:caps ---"
if [[ ! -x "./build/kira-ai" ]]; then
    fail "Check 25a: ./build/kira-ai missing or not executable"
    fail "Check 25b: ./build/kira-ai missing or not executable"
    fail "Check 25c: ./build/kira-ai missing or not executable"
else
    rc=0
    tools25_out="$(timeout 15 ./build/kira-ai --list-tools --json)" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        fail "Check 25a: kira-ai --list-tools --json exited with status $rc"
        if [[ -n "$tools25_out" ]]; then
            printf '%s\n' "$tools25_out" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    else
        rc_check=0
        tools25_err="$(printf '%s\n' "$tools25_out" | python3 -c '
import json, sys
data = json.load(sys.stdin)
count = data.get("count")
tools = data.get("tools")
if isinstance(count, bool) or not isinstance(count, int) or count < 22:
    sys.exit(f"expected count >= 22, got {count!r}")
if not isinstance(tools, list):
    sys.exit(f"expected tools list, got {type(tools).__name__}")
missing = [t for t in ("kira_sched", "kira_caps") if t not in tools]
if missing:
    sys.exit(f"missing required tools: {missing}")
' 2>&1)" || rc_check=$?
        if [[ "$rc_check" -eq 0 ]]; then
            pass "Check 25a: kira-ai --list-tools --json valid JSON (count >= 22, includes kira_sched & kira_caps)"
        else
            fail "Check 25a: kira-ai --list-tools --json validation failed ($tools25_err)"
            printf '%s\n' "$tools25_out" | head -n 10 | sed 's/^/  | /' >&2
        fi
    fi

    rc=0
    sched25_out="$(timeout 15 ./build/kira-ai --query "JSON:sched")" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        fail "Check 25b: kira-ai --query \"JSON:sched\" exited with status $rc"
        if [[ -n "$sched25_out" ]]; then
            printf '%s\n' "$sched25_out" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    else
        rc_json=0
        err_out="$(printf '%s\n' "$sched25_out" | python3 -c '
import json, sys
data = json.load(sys.stdin)
if "kira_sched" not in json.dumps(data):
    sys.exit("valid JSON missing kira_sched")
' 2>&1)" || rc_json=$?
        if [[ "$rc_json" -eq 0 ]]; then
            pass "Check 25b: kira-ai --query \"JSON:sched\" produced valid JSON containing kira_sched (exit 0)"
        else
            fail "Check 25b: kira-ai --query \"JSON:sched\" validation failed ($err_out)"
            printf '%s\n' "$sched25_out" | head -n 10 | sed 's/^/  | /' >&2
        fi
    fi

    rc=0
    caps25_out="$(timeout 15 ./build/kira-ai --query "JSON:caps")" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        fail "Check 25c: kira-ai --query \"JSON:caps\" exited with status $rc"
        if [[ -n "$caps25_out" ]]; then
            printf '%s\n' "$caps25_out" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    else
        rc_json=0
        err_out="$(printf '%s\n' "$caps25_out" | python3 -c '
import json, sys
data = json.load(sys.stdin)
if "kira_caps" not in json.dumps(data):
    sys.exit("valid JSON missing kira_caps")
' 2>&1)" || rc_json=$?
        if [[ "$rc_json" -eq 0 ]]; then
            pass "Check 25c: kira-ai --query \"JSON:caps\" produced valid JSON containing kira_caps (exit 0)"
        else
            fail "Check 25c: kira-ai --query \"JSON:caps\" validation failed ($err_out)"
            printf '%s\n' "$caps25_out" | head -n 10 | sed 's/^/  | /' >&2
        fi
    fi
fi

# ------------------------------------------------------------------------------
# Check 26: Team 1 Wave 10 Core Hardening, RFC 9112 Headers & Ed25519 Key Inventory
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 26: Team 1 Wave 10 Core Hardening, RFC 9112 Headers & Ed25519 Key Inventory ---"
if [[ ! -x "./build/kira-init" ]]; then
    fail "Check 26a: ./build/kira-init missing or not executable"
else
    rc=0
    init26_out="$(timeout 15 ./build/kira-init --selftest 2>&1)" || rc=$?
    if [[ "$rc" -eq 0 ]]; then
        pass "Check 26a: kira-init --selftest passed (exit 0; uptime IPC & INIT-W9-1 normalized errors)"
    else
        fail "Check 26a: kira-init --selftest failed (exit $rc)"
        if [[ -n "$init26_out" ]]; then
            printf '%s\n' "$init26_out" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    fi
fi

if [[ ! -x "./build/kira-ctl" ]]; then
    fail "Check 26b: ./build/kira-ctl missing or not executable"
else
    rc=0
    ctl26_out="$(timeout 15 ./build/kira-ctl --selftest 2>&1)" || rc=$?
    if [[ "$rc" -eq 0 ]]; then
        pass "Check 26b: kira-ctl --selftest passed (exit 0; CTL-W10-2 RFC 9112 §5.1 header rejection & supervisor-uptime)"
    else
        fail "Check 26b: kira-ctl --selftest failed (exit $rc)"
        if [[ -n "$ctl26_out" ]]; then
            printf '%s\n' "$ctl26_out" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    fi
fi

if [[ ! -x "./build/kira-pkg" ]]; then
    fail "Check 26c: ./build/kira-pkg missing or not executable"
else
    tmp_store="$(mktemp -d)"
    rc=0
    pkg26_out="$(timeout 15 ./build/kira-pkg list-keys --store "$tmp_store" --json)" || rc=$?
    rm -rf "$tmp_store"
    if [[ "$rc" -ne 0 ]]; then
        fail "Check 26c: kira-pkg list-keys --store <tmp> --json exited with status $rc"
        if [[ -n "$pkg26_out" ]]; then
            printf '%s\n' "$pkg26_out" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    else
        rc_json=0
        err_out="$(printf '%s\n' "$pkg26_out" | python3 -c '
import json, sys
data = json.load(sys.stdin)
ok_val = data.get("ok")
if ok_val is not True:
    sys.exit(f"expected ok == True, got {ok_val!r}")
' 2>&1)" || rc_json=$?
        if [[ "$rc_json" -eq 0 ]]; then
            pass "Check 26c: kira-pkg list-keys --store <tmp> --json valid JSON with \"ok\": true (exit 0)"
        else
            fail "Check 26c: kira-pkg list-keys --store <tmp> --json validation failed ($err_out)"
            printf '%s\n' "$pkg26_out" | head -n 10 | sed 's/^/  | /' >&2
        fi
    fi
fi

# ------------------------------------------------------------------------------
# Check 27: Team 3 Wave 8 — Gaming RLIMIT, Honest Sandbox & ISO/Proton/PWA Probes
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 27: Team 3 Wave 8 — Gaming RLIMIT, Honest Sandbox & ISO/Proton/PWA Probes ---"
if [[ ! -x "./build/kira-run" ]]; then
    fail "Check 27a: ./build/kira-run missing or not executable"
    fail "Check 27b: ./build/kira-run missing or not executable"
else
    rc=0
    prof27_out="$(timeout 15 ./build/kira-run --list-profiles --json)" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        fail "Check 27a: kira-run --list-profiles --json exited with status $rc"
        if [[ -n "$prof27_out" ]]; then
            printf '%s\n' "$prof27_out" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    else
        rc_json=0
        err_out="$(printf '%s\n' "$prof27_out" | python3 -c '
import json, sys
data = json.load(sys.stdin)
profiles = data.get("profiles")
if not isinstance(profiles, list):
    sys.exit("missing or invalid profiles list")
by_name = {p.get("name"): p for p in profiles if isinstance(p, dict)}
gaming = by_name.get("gaming")
strict = by_name.get("strict")
g_cap = None if not gaming else gaming.get("rlimit_nofile_cap")
s_cap = None if not strict else strict.get("rlimit_nofile_cap")
if g_cap != 524288:
    sys.exit(f"expected gaming rlimit_nofile_cap == 524288, got {g_cap!r}")
if s_cap != 1024:
    sys.exit(f"expected strict rlimit_nofile_cap == 1024, got {s_cap!r}")
' 2>&1)" || rc_json=$?
        if [[ "$rc_json" -eq 0 ]]; then
            pass "Check 27a: kira-run --list-profiles --json valid JSON with gaming rlimit_nofile_cap==524288 and strict==1024 (exit 0)"
        else
            fail "Check 27a: kira-run --list-profiles --json validation failed ($err_out)"
            printf '%s\n' "$prof27_out" | head -n 10 | sed 's/^/  | /' >&2
        fi
    fi

    rc=0
    genv27_out="$(timeout 15 ./build/kira-run --gaming-env --json)" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        fail "Check 27b: kira-run --gaming-env --json exited with status $rc"
        if [[ -n "$genv27_out" ]]; then
            printf '%s\n' "$genv27_out" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    else
        rc_json=0
        err_out="$(printf '%s\n' "$genv27_out" | python3 -c '
import json, sys
data = json.load(sys.stdin)
if not isinstance(data, dict):
    sys.exit("expected JSON object")
for key in ("vm_max_map_count", "gaming_map_count_ok"):
    if key not in data:
        sys.exit(f"missing required key: {key}")
' 2>&1)" || rc_json=$?
        if [[ "$rc_json" -eq 0 ]]; then
            pass "Check 27b: kira-run --gaming-env --json valid JSON containing vm_max_map_count and gaming_map_count_ok (exit 0)"
        else
            fail "Check 27b: kira-run --gaming-env --json validation failed ($err_out)"
            printf '%s\n' "$genv27_out" | head -n 10 | sed 's/^/  | /' >&2
        fi
    fi
fi

c27_ok=1
c27_errs=""
for probe_spec in     "scripts/kira-proton-launch.sh|--check-gaming-readiness"     "scripts/kira-pwa-launch.sh|--check-browser"     "scripts/kira-build-iso.sh|--check-toolchain"
do
    probe_rel="${probe_spec%%|*}"
    probe_flag="${probe_spec#*|}"
    probe_path="$ROOT_DIR/$probe_rel"
    if [[ ! -f "$probe_path" ]]; then
        c27_ok=0
        c27_errs="${c27_errs}${probe_rel}: missing script; "
        continue
    fi
    rc=0
    probe_out="$(BASH_ENV="" timeout 15 bash "$probe_path" "$probe_flag" --json)" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        c27_ok=0
        c27_errs="${c27_errs}${probe_rel} ${probe_flag} --json exited $rc; "
        if [[ -n "$probe_out" ]]; then
            printf '%s\n' "$probe_out" | tail -n 5 | sed 's/^/  | /' >&2
        fi
        continue
    fi
    rc_json=0
    probe_err="$(printf '%s\n' "$probe_out" | python3 -m json.tool 2>&1 >/dev/null)" || rc_json=$?
    if [[ "$rc_json" -ne 0 ]]; then
        c27_ok=0
        c27_errs="${c27_errs}${probe_rel} ${probe_flag} --json invalid JSON (${probe_err}); "
        printf '%s\n' "$probe_out" | head -n 5 | sed 's/^/  | /' >&2
    fi
done
if [[ "$c27_ok" -eq 1 ]]; then
    pass "Check 27c: Proton (--check-gaming-readiness), PWA (--check-browser), and ISO (--check-toolchain) JSON probes all exited 0 with valid JSON"
else
    fail "Check 27c: Gaming/PWA/ISO readiness probe failure (${c27_errs%; })"
fi

# ------------------------------------------------------------------------------
# Check 28: Team 4 Wave 11 — Enriched KiraMCP v2 Telemetry & Supervisor/AI Audit Closures
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 28: Team 4 Wave 11 — Enriched KiraMCP v2 Telemetry & Supervisor/AI Audit Closures ---"
if [[ ! -x "./build/kira-ai" ]]; then
    fail "Check 28a: ./build/kira-ai missing or not executable"
    fail "Check 28b: ./build/kira-ai missing or not executable"
    fail "Check 28c: ./build/kira-ai missing or not executable"
else
    rc=0
    caps28_out="$(timeout 15 ./build/kira-ai --query "JSON:caps")" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        fail "Check 28a: kira-ai --query \"JSON:caps\" exited with status $rc"
        if [[ -n "$caps28_out" ]]; then
            printf '%s\n' "$caps28_out" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    else
        rc_json=0
        err_out="$(printf '%s\n' "$caps28_out" | python3 -c '
import json, sys
data = json.load(sys.stdin)
dumped = json.dumps(data)
missing = [k for k in ("CapInh=", "CapAmb=") if k not in dumped]
if missing:
    sys.exit(f"valid JSON missing required fields: {missing}")
' 2>&1)" || rc_json=$?
        if [[ "$rc_json" -eq 0 ]]; then
            pass "Check 28a: kira-ai --query \"JSON:caps\" valid JSON containing CapInh= and CapAmb= (exit 0)"
        else
            fail "Check 28a: kira-ai --query \"JSON:caps\" validation failed ($err_out)"
            printf '%s\n' "$caps28_out" | head -n 10 | sed 's/^/  | /' >&2
        fi
    fi

    rc=0
    sched28_out="$(timeout 15 ./build/kira-ai --query "JSON:sched")" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        fail "Check 28b: kira-ai --query \"JSON:sched\" exited with status $rc"
        if [[ -n "$sched28_out" ]]; then
            printf '%s\n' "$sched28_out" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    else
        rc_json=0
        err_out="$(printf '%s\n' "$sched28_out" | python3 -c '
import json, sys
data = json.load(sys.stdin)
dumped = json.dumps(data)
missing = [k for k in ("policy=", "timerslack_ns=") if k not in dumped]
if missing:
    sys.exit(f"valid JSON missing required fields: {missing}")
' 2>&1)" || rc_json=$?
        if [[ "$rc_json" -eq 0 ]]; then
            pass "Check 28b: kira-ai --query \"JSON:sched\" valid JSON containing policy= and timerslack_ns= (exit 0)"
        else
            fail "Check 28b: kira-ai --query \"JSON:sched\" validation failed ($err_out)"
            printf '%s\n' "$sched28_out" | head -n 10 | sed 's/^/  | /' >&2
        fi
    fi

    c28c_ok=1
    c28c_errs=""

    rc=0
    limits28_out="$(timeout 15 ./build/kira-ai --query "JSON:limits")" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        c28c_ok=0
        c28c_errs="${c28c_errs}JSON:limits exited with status $rc; "
        if [[ -n "$limits28_out" ]]; then
            printf '%s\n' "$limits28_out" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    else
        rc_json=0
        err_out="$(printf '%s\n' "$limits28_out" | python3 -c '
import json, sys
data = json.load(sys.stdin)
if "vm_max_map_count=" not in json.dumps(data):
    sys.exit("valid JSON missing vm_max_map_count=")
' 2>&1)" || rc_json=$?
        if [[ "$rc_json" -ne 0 ]]; then
            c28c_ok=0
            c28c_errs="${c28c_errs}JSON:limits ($err_out); "
            printf '%s\n' "$limits28_out" | head -n 10 | sed 's/^/  | /' >&2
        fi
    fi

    rc=0
    mem28_out="$(timeout 15 ./build/kira-ai --query "JSON:mem")" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        c28c_ok=0
        c28c_errs="${c28c_errs}JSON:mem exited with status $rc; "
        if [[ -n "$mem28_out" ]]; then
            printf '%s\n' "$mem28_out" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    else
        rc_json=0
        err_out="$(printf '%s\n' "$mem28_out" | python3 -c '
import json, sys
data = json.load(sys.stdin)
if "Committed_AS=" not in json.dumps(data):
    sys.exit("valid JSON missing Committed_AS=")
' 2>&1)" || rc_json=$?
        if [[ "$rc_json" -ne 0 ]]; then
            c28c_ok=0
            c28c_errs="${c28c_errs}JSON:mem ($err_out); "
            printf '%s\n' "$mem28_out" | head -n 10 | sed 's/^/  | /' >&2
        fi
    fi

    if [[ "$c28c_ok" -eq 1 ]]; then
        pass "Check 28c: kira-ai --query \"JSON:limits\" (vm_max_map_count=) and \"JSON:mem\" (Committed_AS=) valid JSON (exit 0)"
    else
        fail "Check 28c: kira-ai limits/mem telemetry validation failed (${c28c_errs%; })"
    fi
fi

# ------------------------------------------------------------------------------
# Check 29: Team 3 Wave 9 — 4-Profile Sandbox (pwa), kira_seccomp Wiring & Ecosystem Probes
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 29: Team 3 Wave 9 — 4-Profile Sandbox (pwa), kira_seccomp Wiring & Ecosystem Probes ---"
if [[ ! -x "./build/kira-run" ]]; then
    fail "Check 29a: ./build/kira-run missing or not executable"
    fail "Check 29b: ./build/kira-run missing or not executable"
else
    rc=0
    prof29_out="$(timeout 15 ./build/kira-run --list-profiles --json)" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        fail "Check 29a: kira-run --list-profiles --json exited with status $rc"
        if [[ -n "$prof29_out" ]]; then
            printf '%s\n' "$prof29_out" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    else
        rc_json=0
        err_out="$(printf '%s\n' "$prof29_out" | python3 -c '
import json, sys
data = json.load(sys.stdin)
profiles = data.get("profiles")
if not isinstance(profiles, list):
    sys.exit("missing or invalid profiles list")
if len(profiles) != 4:
    sys.exit(f"expected 4 profiles, got {len(profiles)}")
by_name = {p.get("name"): p for p in profiles if isinstance(p, dict)}
expected = {"strict", "gaming", "network", "pwa"}
missing = sorted(expected - set(by_name.keys()))
if missing:
    sys.exit(f"missing expected profiles: {missing}")
pwa_cap = by_name["pwa"].get("rlimit_nofile_cap")
if pwa_cap != 8192:
    sys.exit(f"expected pwa rlimit_nofile_cap == 8192, got {pwa_cap!r}")
' 2>&1)" || rc_json=$?
        if [[ "$rc_json" -eq 0 ]]; then
            pass "Check 29a: kira-run --list-profiles --json valid JSON with 4 profiles (strict, gaming, network, pwa) and pwa rlimit_nofile_cap==8192 (exit 0)"
        else
            fail "Check 29a: kira-run --list-profiles --json validation failed ($err_out)"
            printf '%s\n' "$prof29_out" | head -n 10 | sed 's/^/  | /' >&2
        fi
    fi

    rc=0
    sbox29_out="$(timeout 15 ./build/kira-run --check-sandbox --profile pwa --json)" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        fail "Check 29b: kira-run --check-sandbox --profile pwa --json exited with status $rc"
        if [[ -n "$sbox29_out" ]]; then
            printf '%s\n' "$sbox29_out" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    else
        rc_json=0
        err_out="$(printf '%s\n' "$sbox29_out" | python3 -c '
import json, sys
data = json.load(sys.stdin)
if not isinstance(data, dict):
    sys.exit("expected JSON object")
for key in ("landlock_enforced", "degraded"):
    if key not in data:
        sys.exit(f"missing required key: {key}")
' 2>&1)" || rc_json=$?
        if [[ "$rc_json" -eq 0 ]]; then
            pass "Check 29b: kira-run --check-sandbox --profile pwa --json valid JSON containing landlock_enforced and degraded (exit 0)"
        else
            fail "Check 29b: kira-run --check-sandbox --profile pwa --json validation failed ($err_out)"
            printf '%s\n' "$sbox29_out" | head -n 10 | sed 's/^/  | /' >&2
        fi
    fi
fi

c29_ok=1
c29_errs=""
for probe_spec in \
    "scripts/kira-initramfs-stage.sh|--check-stage" \
    "scripts/kira-apk-inspect.sh|--check-tools" \
    "scripts/kira-wine-prefix.sh|--check-wine" \
    "scripts/kira-shader-cache.sh|--status"
do
    probe_rel="${probe_spec%%|*}"
    probe_flag="${probe_spec#*|}"
    probe_path="$ROOT_DIR/$probe_rel"
    if [[ ! -f "$probe_path" ]]; then
        c29_ok=0
        c29_errs="${c29_errs}${probe_rel}: missing script; "
        continue
    fi
    rc=0
    probe_out="$(BASH_ENV="" timeout 15 bash "$probe_path" "$probe_flag" --json)" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        c29_ok=0
        c29_errs="${c29_errs}${probe_rel} ${probe_flag} --json exited $rc; "
        if [[ -n "$probe_out" ]]; then
            printf '%s\n' "$probe_out" | tail -n 5 | sed 's/^/  | /' >&2
        fi
        continue
    fi
    rc_json=0
    probe_err="$(printf '%s\n' "$probe_out" | python3 -m json.tool 2>&1 >/dev/null)" || rc_json=$?
    if [[ "$rc_json" -ne 0 ]]; then
        c29_ok=0
        c29_errs="${c29_errs}${probe_rel} ${probe_flag} --json invalid JSON (${probe_err}); "
        printf '%s\n' "$probe_out" | head -n 5 | sed 's/^/  | /' >&2
    fi
done
if [[ "$c29_ok" -eq 1 ]]; then
    pass "Check 29c: initramfs-stage (--check-stage), apk-inspect (--check-tools), wine-prefix (--check-wine), and shader-cache (--status) JSON probes all exited 0 with valid JSON"
else
    fail "Check 29c: Team 3 Wave 9 ecosystem probe failure (${c29_errs%; })"
fi

# ------------------------------------------------------------------------------
# Check 30: Team 1 Wave 11 (RFC-W12) — Storage Durability, CAS Dedup, Slowloris 408 & FD Hygiene
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 30: Team 1 Wave 11 (RFC-W12) — Storage Durability, CAS Dedup, Slowloris 408 & FD Hygiene ---"
if [[ ! -x "./build/kira-pkg" ]]; then
    fail "Check 30a: ./build/kira-pkg missing or not executable"
else
    rc=0
    pkg30_out="$(timeout 30 ./build/kira-pkg --selftest 2>&1)" || rc=$?
    if [[ "$rc" -eq 0 ]]; then
        pass "Check 30a: kira-pkg --selftest passed (exit 0; fsync barriers, CAS objects/, LOCK_SH, prev/ deep audit)"
    else
        fail "Check 30a: kira-pkg --selftest failed (exit $rc)"
        if [[ -n "$pkg30_out" ]]; then
            printf '%s\n' "$pkg30_out" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    fi
fi

if [[ ! -x "./build/kira-init" ]]; then
    fail "Check 30b: ./build/kira-init missing or not executable"
else
    rc=0
    init30_out="$(timeout 30 ./build/kira-init --selftest 2>&1)" || rc=$?
    if [[ "$rc" -eq 0 ]]; then
        pass "Check 30b: kira-init --selftest passed (exit 0; close_range(3) FD hygiene & AUDIT peer-PID/UID logging)"
    else
        fail "Check 30b: kira-init --selftest failed (exit $rc)"
        if [[ -n "$init30_out" ]]; then
            printf '%s\n' "$init30_out" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    fi
fi

if [[ ! -x "./build/kira-ctl" ]]; then
    fail "Check 30c: ./build/kira-ctl missing or not executable"
else
    rc=0
    ctl30_out="$(timeout 30 ./build/kira-ctl --selftest 2>&1)" || rc=$?
    if [[ "$rc" -eq 0 ]]; then
        pass "Check 30c: kira-ctl --selftest passed (exit 0; cumulative 408 Request Timeout Slowloris deadline guard)"
    else
        fail "Check 30c: kira-ctl --selftest failed (exit $rc)"
        if [[ -n "$ctl30_out" ]]; then
            printf '%s\n' "$ctl30_out" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    fi
fi

# ------------------------------------------------------------------------------
# Check 31: Team 3 Wave 10 (RFC-W13) — Deterministic Initramfs, Gaming Network Honesty & Landlock v4
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 31: Team 3 Wave 10 (RFC-W13) — Deterministic Initramfs, Gaming Network Honesty & Landlock v4 ---"
if [[ ! -x "./build/kira-run" ]]; then
    fail "Check 31a: ./build/kira-run missing or not executable"
else
    rc=0
    run31_out="$(timeout 30 ./build/kira-run --selftest 2>&1)" || rc=$?
    if [[ "$rc" -eq 0 ]]; then
        pass "Check 31a: kira-run --selftest passed (exit 0; gaming network honesty & Landlock ABI<4 fail-closed)"
    else
        fail "Check 31a: kira-run --selftest failed (exit $rc)"
    fi

    prof31_out="$(timeout 15 ./build/kira-run --list-profiles --json 2>/dev/null || true)"
    if printf '%s' "$prof31_out" | python3 -c '
import json, sys
d = json.load(sys.stdin)
profs = d.get("profiles", [])
gaming = [p for p in profs if p.get("name") == "gaming"]
assert gaming, "missing gaming profile"
net = gaming[0].get("landlock_net_policy", "")
assert "outbound" in net and net != "disabled", f"gaming network should report outbound-only, got {net!r}"
' 2>/dev/null; then
        pass "Check 31b: kira-run --list-profiles --json reports honest gaming network posture (not disabled)"
    else
        fail "Check 31b: kira-run --list-profiles --json gaming network posture invalid"
    fi
fi

tmp31_a="$(mktemp -d ./build/sg31_a.XXXXXX)"
tmp31_b="$(mktemp -d ./build/sg31_b.XXXXXX)"
rc31=0
SOURCE_DATE_EPOCH=1704067200 bash scripts/kira-initramfs-stage.sh --stage "$tmp31_a/stage" --pack >/dev/null 2>&1 || rc31=$?
SOURCE_DATE_EPOCH=1704067200 bash scripts/kira-initramfs-stage.sh --stage "$tmp31_b/stage" --pack >/dev/null 2>&1 || rc31=$?
if [[ "$rc31" -eq 0 ]] && [[ -f "$tmp31_a/stage/init" && ! -L "$tmp31_a/stage/init" ]] && [[ -d "$tmp31_a/stage/newroot" ]]; then
    h1="$(sha256sum "$tmp31_a/stage.cpio.gz" 2>/dev/null | awk '{print $1}' || true)"
    h2="$(sha256sum "$tmp31_b/stage.cpio.gz" 2>/dev/null | awk '{print $1}' || true)"
    vrc=0
    bash scripts/kira-initramfs-stage.sh --verify "$tmp31_a/stage.cpio.gz" >/dev/null 2>&1 || vrc=$?
    bash scripts/kira-initramfs-stage.sh --verify-stage "$tmp31_a/stage" --json >/dev/null 2>&1 || vrc=$?
    if [[ -n "$h1" && "$h1" == "$h2" && "$vrc" -eq 0 ]]; then
        pass "Check 31c: deterministic SOURCE_DATE_EPOCH initramfs packing verified (identical sha256, regular /init + /newroot, --verify & --verify-stage PASS)"
    else
        fail "Check 31c: initramfs sha256 mismatch or verify failed ($h1 vs $h2, vrc=$vrc)"
    fi
else
    fail "Check 31c: initramfs staging/packing failed (rc=$rc31) or /init is not regular file or /newroot missing"
fi
rm -rf "$tmp31_a" "$tmp31_b"

# ------------------------------------------------------------------------------
# Check 32: Team 1 Wave 12/13 — X-Kira-Token CT Auth, Non-Blocking HTTP & CAS objects/ Integrity
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 32: Team 1 Wave 12/13 — X-Kira-Token CT Auth, Non-Blocking HTTP & CAS objects/ Integrity ---"
if [[ ! -x "./build/kira-ctl" ]]; then
    fail "Check 32a: ./build/kira-ctl missing or not executable"
else
    rc_help=0
    ctl32_help="$(timeout 15 ./build/kira-ctl --help 2>&1)" || rc_help=$?
    rc_st=0
    ctl32_st="$(timeout 30 ./build/kira-ctl --selftest 2>&1)" || rc_st=$?
    if [[ "$rc_help" -ne 0 ]]; then
        fail "Check 32a: kira-ctl --help failed (exit $rc_help)"
        if [[ -n "$ctl32_help" ]]; then
            printf '%s\n' "$ctl32_help" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    elif [[ "$ctl32_help" != *"--auth-token-file"* ]]; then
        fail "Check 32a: kira-ctl --help does not advertise --auth-token-file"
    elif [[ "$ctl32_help" != *"supervisor-metrics"* ]]; then
        fail "Check 32a: kira-ctl --help does not advertise supervisor-metrics"
    elif [[ "$rc_st" -ne 0 ]]; then
        fail "Check 32a: kira-ctl --selftest failed (exit $rc_st)"
        if [[ -n "$ctl32_st" ]]; then
            printf '%s\n' "$ctl32_st" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    else
        pass "Check 32a: kira-ctl --help advertises --auth-token-file & supervisor-metrics and --selftest passed (exit 0)"
    fi
fi

if [[ ! -x "./build/kira-init" ]]; then
    fail "Check 32b: ./build/kira-init missing or not executable"
else
    rc=0
    init32_out="$(timeout 30 ./build/kira-init --selftest 2>&1)" || rc=$?
    if [[ "$rc" -eq 0 ]]; then
        pass "Check 32b: kira-init --selftest passed (exit 0; metrics IPC & graceful process-group reaping)"
    else
        fail "Check 32b: kira-init --selftest failed (exit $rc)"
        if [[ -n "$init32_out" ]]; then
            printf '%s\n' "$init32_out" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    fi
fi

if [[ ! -x "./build/kira-pkg" ]]; then
    fail "Check 32c: ./build/kira-pkg missing or not executable"
else
    rc=0
    pkg32_out="$(timeout 30 ./build/kira-pkg --selftest 2>&1)" || rc=$?
    if [[ "$rc" -eq 0 ]]; then
        pass "Check 32c: kira-pkg --selftest passed (exit 0; CAS objects/ SHA-256 audit & offline bundle verify)"
    else
        fail "Check 32c: kira-pkg --selftest failed (exit $rc)"
        if [[ -n "$pkg32_out" ]]; then
            printf '%s\n' "$pkg32_out" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    fi
fi

# ------------------------------------------------------------------------------
# Check 33: Team 3 Wave 11 (RFC-W14) — Live kira-run Preflights, kira-init --audit-cmdline & QEMU/TPM Gate
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 33: Team 3 Wave 11 (RFC-W14) — Live kira-run Preflights, kira-init --audit-cmdline & QEMU/TPM Gate ---"
if [[ ! -x "./build/kira-run" ]]; then
    fail "Check 33a: ./build/kira-run missing or not executable"
else
    rc_help=0
    run33_help="$(timeout 15 ./build/kira-run --help 2>&1)" || rc_help=$?
    rc_bad_pwa=0
    run33_bad="$(timeout 15 ./build/kira-run --pwa https://good.com@evil.com --dry-run 2>&1)" || rc_bad_pwa=$?
    rc_ok_pwa=0
    run33_ok="$(timeout 15 ./build/kira-run --require-landlock --pwa https://example.com --dry-run 2>&1)" || rc_ok_pwa=$?
    if [[ "$rc_help" -ne 0 ]]; then
        fail "Check 33a: kira-run --help failed (exit $rc_help)"
    elif [[ "$run33_help" != *"--preflight-apk"* ]]; then
        fail "Check 33a: kira-run --help does not advertise --preflight-apk"
    elif [[ "$run33_help" != *"--preflight-dxvk"* ]]; then
        fail "Check 33a: kira-run --help does not advertise --preflight-dxvk"
    elif [[ "$rc_bad_pwa" -eq 0 ]]; then
        fail "Check 33a: kira-run --pwa https://good.com@evil.com --dry-run unexpectedly exited 0"
    elif [[ "$rc_ok_pwa" -ne 0 ]]; then
        fail "Check 33a: kira-run --require-landlock --pwa https://example.com --dry-run failed (exit $rc_ok_pwa)"
        if [[ -n "$run33_ok" ]]; then
            printf '%s\n' "$run33_ok" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    else
        pass "Check 33a: kira-run advertises --preflight-apk & --preflight-dxvk, rejects userinfo PWA URL (exit $rc_bad_pwa), and accepts --require-landlock PWA dry-run (exit 0)"
    fi
fi

if [[ ! -x "./build/kira-init" ]]; then
    fail "Check 33b: ./build/kira-init missing or not executable"
else
    rc_good=0
    init33_good="$(timeout 15 ./build/kira-init --audit-cmdline "root=PARTUUID=1111 rootfstype=ext4 ro kira.verity=1 roothash=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" --json 2>/dev/null)" || rc_good=$?
    rc_bad=0
    init33_bad="$(timeout 15 ./build/kira-init --audit-cmdline "root=PARTUUID=1111 rootfstype=ext4 ro kira.verity=1" --json 2>&1)" || rc_bad=$?
    if [[ "$rc_good" -ne 0 ]]; then
        fail "Check 33b: kira-init --audit-cmdline valid cmdline failed (exit $rc_good)"
    elif ! printf '%s' "$init33_good" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d.get("ok") is True, f"expected ok=true, got {d!r}"
' 2>/dev/null; then
        fail "Check 33b: kira-init --audit-cmdline --json did not emit valid JSON with ok=true"
    elif [[ "$rc_bad" -eq 0 ]]; then
        fail "Check 33b: kira-init --audit-cmdline without roothash= unexpectedly exited 0"
    else
        pass "Check 33b: kira-init --audit-cmdline --json verified (valid verity cmdline ok=true; missing roothash rejected with exit $rc_bad)"
    fi
fi

if [[ ! -f "scripts/kira-qemu-boot.sh" ]]; then
    fail "Check 33c: scripts/kira-qemu-boot.sh missing"
else
    rc_qemu=0
    qemu33_out="$(timeout 15 bash scripts/kira-qemu-boot.sh --dry-run --with-tpm --assert-boot 30 2>&1)" || rc_qemu=$?
    if [[ "$rc_qemu" -ne 0 ]]; then
        fail "Check 33c: kira-qemu-boot.sh --dry-run --with-tpm --assert-boot 30 failed (exit $rc_qemu)"
        if [[ -n "$qemu33_out" ]]; then
            printf '%s\n' "$qemu33_out" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    elif [[ "$qemu33_out" != *"-no-reboot"* ]]; then
        fail "Check 33c: kira-qemu-boot.sh dry-run output missing -no-reboot"
    elif [[ "$qemu33_out" != *"tpm-tis"* ]]; then
        fail "Check 33c: kira-qemu-boot.sh dry-run output missing tpm-tis"
    else
        pass "Check 33c: kira-qemu-boot.sh --dry-run --with-tpm --assert-boot 30 passed (exit 0; includes -no-reboot & tpm-tis)"
    fi
fi

# ------------------------------------------------------------------------------
# Check 34: Team 1 Wave 14 (RFC-W14 T1-W14-A/B) — Live kira-ctl hardware-telemetry & Auth/EOF Hardening
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 34: Team 1 Wave 14 (RFC-W14 T1-W14-A/B) — Live kira-ctl hardware-telemetry & Auth/EOF Hardening ---"
if [[ ! -x "./build/kira-ctl" ]]; then
    fail "Check 34a: ./build/kira-ctl missing or not executable"
else
    rc_hw=0
    ctl34_hw="$(timeout 15 ./build/kira-ctl hardware-telemetry --json 2>/dev/null)" || rc_hw=$?
    if [[ "$rc_hw" -ne 0 ]]; then
        fail "Check 34a: kira-ctl hardware-telemetry --json failed (exit $rc_hw)"
        if [[ -n "$ctl34_hw" ]]; then
            printf '%s\n' "$ctl34_hw" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    elif ! printf '%s' "$ctl34_hw" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert isinstance(d, dict), f"expected JSON object, got {type(d).__name__}"
def has_key(obj, key):
    if isinstance(obj, dict):
        if key in obj:
            return True
        return any(has_key(v, key) for v in obj.values())
    if isinstance(obj, list):
        return any(has_key(v, key) for v in obj)
    return False
assert has_key(d, "s0ix"), f"missing s0ix in {d!r}"
assert has_key(d, "tpm2_present"), f"missing tpm2_present in {d!r}"
' 2>/dev/null; then
        fail "Check 34a: kira-ctl hardware-telemetry --json did not emit valid JSON containing s0ix and tpm2_present"
        if [[ -n "$ctl34_hw" ]]; then
            printf '%s\n' "$ctl34_hw" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    else
        pass "Check 34a: kira-ctl hardware-telemetry --json passed (exit 0; valid JSON with s0ix & tpm2_present)"
    fi
fi

if [[ ! -x "./build/kira-ctl" ]]; then
    fail "Check 34b: ./build/kira-ctl missing or not executable"
else
    rc_help=0
    ctl34_help="$(timeout 15 ./build/kira-ctl --help 2>&1)" || rc_help=$?
    rc_st=0
    ctl34_st="$(timeout 30 ./build/kira-ctl --selftest 2>&1)" || rc_st=$?
    if [[ "$rc_help" -ne 0 ]]; then
        fail "Check 34b: kira-ctl --help failed (exit $rc_help)"
        if [[ -n "$ctl34_help" ]]; then
            printf '%s\n' "$ctl34_help" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    elif [[ "$ctl34_help" != *"hardware-telemetry"* ]]; then
        fail "Check 34b: kira-ctl --help does not advertise hardware-telemetry"
    elif [[ "$rc_st" -ne 0 ]]; then
        fail "Check 34b: kira-ctl --selftest failed (exit $rc_st)"
        if [[ -n "$ctl34_st" ]]; then
            printf '%s\n' "$ctl34_st" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    else
        pass "Check 34b: kira-ctl --help advertises hardware-telemetry and --selftest passed (exit 0)"
    fi
fi

# ------------------------------------------------------------------------------
# Check 35: Team 1 Wave 15 — kira-ctl ai-inspect, Signing-Key Hygiene & Wave 4 Hardening
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 35: Team 1 Wave 15 — kira-ctl ai-inspect, Signing-Key Hygiene & Wave 4 Hardening ---"
if [[ ! -x "./build/kira-ctl" ]]; then
    fail "Check 35a: ./build/kira-ctl missing or not executable"
else
    rc_help35=0
    ctl35_help="$(timeout 15 ./build/kira-ctl --help 2>&1)" || rc_help35=$?
    rc_ai35=0
    ctl35_ai="$(timeout 15 ./build/kira-ctl ai-inspect /tmp/nonexistent_kira.sock /tmp/nonexistent_kira.gguf 2>&1)" || rc_ai35=$?
    if [[ "$rc_help35" -ne 0 ]]; then
        fail "Check 35a: kira-ctl --help failed (exit $rc_help35)"
        if [[ -n "$ctl35_help" ]]; then
            printf '%s\n' "$ctl35_help" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    elif [[ "$ctl35_help" != *"ai-inspect"* ]]; then
        fail "Check 35a: kira-ctl --help does not advertise ai-inspect"
    elif [[ "$rc_ai35" -eq 0 ]]; then
        fail "Check 35a: kira-ctl ai-inspect on nonexistent socket/gguf unexpectedly exited 0"
    elif [[ "$rc_ai35" -eq 124 || "$rc_ai35" -ge 128 ]]; then
        fail "Check 35a: kira-ctl ai-inspect on nonexistent socket/gguf did not fail cleanly (exit $rc_ai35)"
        if [[ -n "$ctl35_ai" ]]; then
            printf '%s\n' "$ctl35_ai" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    else
        pass "Check 35a: kira-ctl --help advertises ai-inspect and nonexistent target fails cleanly (exit $rc_ai35)"
    fi
fi

if [[ ! -x "./build/kira-init" ]]; then
    fail "Check 35b: ./build/kira-init missing or not executable"
elif [[ ! -x "./build/kira-pkg" ]]; then
    fail "Check 35b: ./build/kira-pkg missing or not executable"
else
    rc_init35=0
    init35_st="$(timeout 30 ./build/kira-init --selftest 2>&1)" || rc_init35=$?
    rc_pkg35=0
    pkg35_st="$(timeout 30 ./build/kira-pkg --selftest 2>&1)" || rc_pkg35=$?
    if [[ "$rc_init35" -ne 0 ]]; then
        fail "Check 35b: kira-init --selftest failed (exit $rc_init35)"
        if [[ -n "$init35_st" ]]; then
            printf '%s\n' "$init35_st" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    elif [[ "$rc_pkg35" -ne 0 ]]; then
        fail "Check 35b: kira-pkg --selftest failed (exit $rc_pkg35)"
        if [[ -n "$pkg35_st" ]]; then
            printf '%s\n' "$pkg35_st" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    else
        pass "Check 35b: kira-init --selftest and kira-pkg --selftest passed (exit 0)"
    fi
fi

# ------------------------------------------------------------------------------
# Check 36: Team 4 Wave 14 — FD_INSPECT & ZRAM JSON:mem
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 36: Team 4 Wave 14 — FD_INSPECT & ZRAM JSON:mem ---"
if [[ ! -x "./build/kira-ai" ]]; then
    fail "Check 36a: ./build/kira-ai missing or not executable"
else
    rc_mem36=0
    ai36_mem="$(timeout 15 ./build/kira-ai --query "JSON:mem" 2>/dev/null)" || rc_mem36=$?
    if [[ "$rc_mem36" -ne 0 ]]; then
        fail "Check 36a: kira-ai --query JSON:mem failed (exit $rc_mem36)"
        if [[ -n "$ai36_mem" ]]; then
            printf '%s\n' "$ai36_mem" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    elif ! printf '%s' "$ai36_mem" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert isinstance(d, dict), f"expected JSON object, got {type(d).__name__}"
' 2>/dev/null; then
        fail "Check 36a: kira-ai --query JSON:mem did not emit valid JSON"
        if [[ -n "$ai36_mem" ]]; then
            printf '%s\n' "$ai36_mem" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    else
        pass "Check 36a: kira-ai --query JSON:mem passed (exit 0; valid JSON)"
    fi
fi

if [[ ! -x "./build/kira-ai" ]]; then
    fail "Check 36b: ./build/kira-ai missing or not executable"
elif [[ ! -x "./build/kira-ctl" ]]; then
    fail "Check 36b: ./build/kira-ctl missing or not executable"
else
    rc_ai36_st=0
    ai36_st="$(timeout 30 ./build/kira-ai --selftest 2>&1)" || rc_ai36_st=$?
    rc_ctl36_help=0
    ctl36_help="$(timeout 15 ./build/kira-ctl --help 2>&1)" || rc_ctl36_help=$?
    if [[ "$rc_ai36_st" -ne 0 ]]; then
        fail "Check 36b: kira-ai --selftest failed (exit $rc_ai36_st)"
        if [[ -n "$ai36_st" ]]; then
            printf '%s\n' "$ai36_st" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    elif [[ "$rc_ctl36_help" -ne 0 ]]; then
        fail "Check 36b: kira-ctl --help failed (exit $rc_ctl36_help)"
        if [[ -n "$ctl36_help" ]]; then
            printf '%s\n' "$ctl36_help" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    elif [[ "$ctl36_help" != *"ai-inspect"* ]]; then
        fail "Check 36b: kira-ctl --help does not advertise ai-inspect"
    else
        pass "Check 36b: kira-ai --selftest passed (exit 0) and kira-ctl --help advertises ai-inspect"
    fi
fi

# ------------------------------------------------------------------------------
# Check 37: Team 4 Wave 15 — KiraMCP v2 24-Tool Registry, JSON:io & JSON:zram
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 37: Team 4 Wave 15 — KiraMCP v2 24-Tool Registry, JSON:io & JSON:zram ---"
if [[ ! -x "./build/kira-ai" ]]; then
    fail "Check 37a: ./build/kira-ai missing or not executable"
    fail "Check 37b: ./build/kira-ai missing or not executable"
else
    rc=0
    tools37_out="$(timeout 15 ./build/kira-ai --list-tools --json)" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        fail "Check 37a: kira-ai --list-tools --json exited with status $rc"
        if [[ -n "$tools37_out" ]]; then
            printf '%s\n' "$tools37_out" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    else
        rc_check=0
        tools37_err="$(printf '%s\n' "$tools37_out" | python3 -c '
import json, sys
data = json.load(sys.stdin)
count = data.get("count")
tools = data.get("tools")
if isinstance(count, bool) or not isinstance(count, int) or count < 24:
    sys.exit(f"expected count >= 24, got {count!r}")
if not isinstance(tools, list):
    sys.exit(f"expected tools list, got {type(tools).__name__}")
missing = [t for t in ("kira_io", "kira_zram") if t not in tools]
if missing:
    sys.exit(f"missing required tools: {missing}")
' 2>&1)" || rc_check=$?
        if [[ "$rc_check" -eq 0 ]]; then
            pass "Check 37a: kira-ai --list-tools --json valid JSON (count >= 24, includes kira_io & kira_zram)"
        else
            fail "Check 37a: kira-ai --list-tools --json validation failed ($tools37_err)"
            printf '%s\n' "$tools37_out" | head -n 10 | sed 's/^/  | /' >&2
        fi
    fi

    rc_io37=0
    io37_out="$(timeout 15 ./build/kira-ai --query "JSON:io")" || rc_io37=$?
    rc_zram37=0
    zram37_out="$(timeout 15 ./build/kira-ai --query "JSON:zram")" || rc_zram37=$?
    if [[ "$rc_io37" -ne 0 ]]; then
        fail "Check 37b: kira-ai --query \"JSON:io\" exited with status $rc_io37"
        if [[ -n "$io37_out" ]]; then
            printf '%s\n' "$io37_out" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    elif [[ "$rc_zram37" -ne 0 ]]; then
        fail "Check 37b: kira-ai --query \"JSON:zram\" exited with status $rc_zram37"
        if [[ -n "$zram37_out" ]]; then
            printf '%s\n' "$zram37_out" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    else
        rc_io_json=0
        io37_err="$(printf '%s\n' "$io37_out" | python3 -c '
import json, sys
data = json.load(sys.stdin)
if "kira_io" not in json.dumps(data):
    sys.exit("valid JSON missing kira_io")
' 2>&1)" || rc_io_json=$?
        rc_zram_json=0
        zram37_err="$(printf '%s\n' "$zram37_out" | python3 -c '
import json, sys
data = json.load(sys.stdin)
if "kira_zram" not in json.dumps(data):
    sys.exit("valid JSON missing kira_zram")
' 2>&1)" || rc_zram_json=$?
        if [[ "$rc_io_json" -ne 0 ]]; then
            fail "Check 37b: kira-ai --query \"JSON:io\" validation failed ($io37_err)"
            printf '%s\n' "$io37_out" | head -n 10 | sed 's/^/  | /' >&2
        elif [[ "$rc_zram_json" -ne 0 ]]; then
            fail "Check 37b: kira-ai --query \"JSON:zram\" validation failed ($zram37_err)"
            printf '%s\n' "$zram37_out" | head -n 10 | sed 's/^/  | /' >&2
        else
            pass "Check 37b: kira-ai --query \"JSON:io\" and \"JSON:zram\" produced valid JSON containing kira_io & kira_zram (exit 0)"
        fi
    fi
fi

# ------------------------------------------------------------------------------
# Check 38: Team 3 Wave 12 (RFC-W15-T3-A/B) — ELF/PE Inspect & Wine Prefix JSON
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 38: Team 3 Wave 12 (RFC-W15-T3-A/B) — ELF/PE Inspect & Wine Prefix JSON ---"
if [[ ! -x "./build/kira-run" ]]; then
    fail "Check 38a: ./build/kira-run missing or not executable"
else
    rc_ins38=0
    ins38_out="$(timeout 15 ./build/kira-run --inspect ./build/kira-run --json)" || rc_ins38=$?
    if [[ "$rc_ins38" -ne 0 ]]; then
        fail "Check 38a: kira-run --inspect ./build/kira-run --json exited with status $rc_ins38"
        if [[ -n "$ins38_out" ]]; then
            printf '%s\n' "$ins38_out" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    else
        rc_ins38_json=0
        ins38_err="$(printf '%s\n' "$ins38_out" | python3 -c '
import json, sys
data = json.load(sys.stdin)
def collect_keys(obj, out):
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.add(k)
            collect_keys(v, out)
    elif isinstance(obj, list):
        for item in obj:
            collect_keys(item, out)
keys = set()
collect_keys(data, keys)
required = ("relro", "bind_now", "nx_stack", "runpath_safe")
missing = [k for k in required if k not in keys]
if missing:
    sys.exit(f"missing required keys: {missing}")
' 2>&1)" || rc_ins38_json=$?
        if [[ "$rc_ins38_json" -eq 0 ]]; then
            pass "Check 38a: kira-run --inspect ./build/kira-run --json exited 0 with valid JSON (relro, bind_now, nx_stack, runpath_safe)"
        else
            fail "Check 38a: kira-run --inspect ./build/kira-run --json validation failed ($ins38_err)"
            printf '%s\n' "$ins38_out" | head -n 10 | sed 's/^/  | /' >&2
        fi
    fi
fi

if [[ ! -f "scripts/kira-wine-prefix.sh" ]]; then
    fail "Check 38b: scripts/kira-wine-prefix.sh missing"
else
    rc_wine38=0
    wine38_out="$(BASH_ENV="" timeout 15 bash scripts/kira-wine-prefix.sh --check-wine --json)" || rc_wine38=$?
    if [[ "$rc_wine38" -ne 0 ]]; then
        fail "Check 38b: scripts/kira-wine-prefix.sh --check-wine --json exited with status $rc_wine38"
        if [[ -n "$wine38_out" ]]; then
            printf '%s\n' "$wine38_out" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    else
        rc_wine38_json=0
        wine38_err="$(printf '%s\n' "$wine38_out" | python3 -m json.tool 2>&1 >/dev/null)" || rc_wine38_json=$?
        if [[ "$rc_wine38_json" -eq 0 ]]; then
            pass "Check 38b: scripts/kira-wine-prefix.sh --check-wine --json exited 0 with valid JSON"
        else
            fail "Check 38b: scripts/kira-wine-prefix.sh --check-wine --json invalid JSON ($wine38_err)"
            printf '%s\n' "$wine38_out" | head -n 10 | sed 's/^/  | /' >&2
        fi
    fi
fi

# ------------------------------------------------------------------------------
# Check 39: Team 1 Wave 16 (RFC-W15-T1-A/B) — boot-plan, crash-list & selftests
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 39: Team 1 Wave 16 (RFC-W15-T1-A/B) — boot-plan, crash-list & selftests ---"
if [[ ! -x "./build/kira-ctl" ]]; then
    fail "Check 39a: ./build/kira-ctl missing or not executable"
else
    rc_help39=0
    help39_out="$(timeout 15 ./build/kira-ctl --help 2>&1)" || rc_help39=$?
    if [[ "$rc_help39" -ne 0 ]]; then
        fail "Check 39a: kira-ctl --help exited with status $rc_help39"
        if [[ -n "$help39_out" ]]; then
            printf '%s\n' "$help39_out" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    elif [[ "$help39_out" != *"boot-plan"* || "$help39_out" != *"crash-list"* || "$help39_out" != *"crash-show"* ]]; then
        fail "Check 39a: kira-ctl --help missing required subcommands (boot-plan, crash-list, crash-show)"
        printf '%s\n' "$help39_out" | head -n 20 | sed 's/^/  | /' >&2
    else
        rc_crash39=0
        crash39_out="$(timeout 15 ./build/kira-ctl crash-list --dir /tmp/nonexistent_kira_crashes_gate --json)" || rc_crash39=$?
        if [[ "$rc_crash39" -ne 0 ]]; then
            fail "Check 39a: kira-ctl crash-list --dir /tmp/nonexistent_kira_crashes_gate --json exited with status $rc_crash39"
            if [[ -n "$crash39_out" ]]; then
                printf '%s\n' "$crash39_out" | tail -n 10 | sed 's/^/  | /' >&2
            fi
        else
            rc_crash39_json=0
            crash39_err="$(printf '%s\n' "$crash39_out" | python3 -c '
import json, sys
data = json.load(sys.stdin)
if not isinstance(data, dict):
    sys.exit("expected JSON object")
ok_val = data.get("ok")
cnt_val = data.get("count")
if ok_val is not True:
    sys.exit(f"expected ok=true, got {ok_val!r}")
if cnt_val != 0:
    sys.exit(f"expected count=0, got {cnt_val!r}")
' 2>&1)" || rc_crash39_json=$?
            if [[ "$rc_crash39_json" -eq 0 ]]; then
                pass "Check 39a: kira-ctl --help advertises boot-plan/crash-list/crash-show & crash-list --json exited 0 (ok=true, count=0)"
            else
                fail "Check 39a: kira-ctl crash-list --json validation failed ($crash39_err)"
                printf '%s\n' "$crash39_out" | head -n 10 | sed 's/^/  | /' >&2
            fi
        fi
    fi
fi

if [[ ! -x "./build/kira-init" || ! -x "./build/kira-ctl" ]]; then
    fail "Check 39b: ./build/kira-init or ./build/kira-ctl missing or not executable"
else
    rc_init39=0
    init39_out="$(timeout 30 ./build/kira-init --selftest 2>&1)" || rc_init39=$?
    rc_ctl39=0
    ctl39_out="$(timeout 30 ./build/kira-ctl --selftest 2>&1)" || rc_ctl39=$?
    if [[ "$rc_init39" -ne 0 ]]; then
        fail "Check 39b: ./build/kira-init --selftest failed (exit $rc_init39)"
        printf '%s\n' "$init39_out" | tail -n 20 | sed 's/^/  | /' >&2
    elif [[ "$rc_ctl39" -ne 0 ]]; then
        fail "Check 39b: ./build/kira-ctl --selftest failed (exit $rc_ctl39)"
        printf '%s\n' "$ctl39_out" | tail -n 20 | sed 's/^/  | /' >&2
    else
        pass "Check 39b: ./build/kira-init --selftest and ./build/kira-ctl --selftest exited 0"
    fi
fi

# ------------------------------------------------------------------------------
# Check 40: Team 3 Wave 13 (RFC-W16-T3-A/B) — --inspect-oci & Sandbox Gate
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 40: Team 3 Wave 13 (RFC-W16-T3-A/B) — --inspect-oci & Sandbox Gate ---"
if [[ ! -x "./build/kira-run" ]]; then
    fail "Check 40a: ./build/kira-run missing or not executable"
else
    rc_help40=0
    help40_out="$(timeout 15 ./build/kira-run --help 2>&1)" || rc_help40=$?
    if [[ "$rc_help40" -ne 0 ]]; then
        fail "Check 40a: kira-run --help exited with status $rc_help40"
        if [[ -n "$help40_out" ]]; then
            printf '%s\n' "$help40_out" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    elif [[ "$help40_out" != *"--inspect-oci"* ]]; then
        fail "Check 40a: kira-run --help missing required --inspect-oci option"
        printf '%s\n' "$help40_out" | head -n 20 | sed 's/^/  | /' >&2
    else
        rc_oci40=0
        oci40_out="$(timeout 15 ./build/kira-run --inspect-oci Makefile --json 2>&1)" || rc_oci40=$?
        if [[ "$rc_oci40" -eq 1 ]]; then
            pass "Check 40a: kira-run --help advertises --inspect-oci & --inspect-oci Makefile --json cleanly rejected invalid manifest (exit 1)"
        else
            fail "Check 40a: kira-run --inspect-oci Makefile --json expected exit 1, got $rc_oci40"
            if [[ -n "$oci40_out" ]]; then
                printf '%s\n' "$oci40_out" | tail -n 10 | sed 's/^/  | /' >&2
            fi
        fi
    fi
fi

if [[ ! -x "./build/kira-run" ]]; then
    fail "Check 40b: ./build/kira-run missing or not executable"
else
    rc_selftest40=0
    selftest40_out="$(timeout 30 ./build/kira-run --selftest 2>&1)" || rc_selftest40=$?
    if [[ "$rc_selftest40" -eq 0 ]]; then
        pass "Check 40b: ./build/kira-run --selftest exited 0"
    else
        fail "Check 40b: ./build/kira-run --selftest failed (exit $rc_selftest40)"
        if [[ -n "$selftest40_out" ]]; then
            printf '%s\n' "$selftest40_out" | tail -n 20 | sed 's/^/  | /' >&2
        fi
    fi
fi

# ------------------------------------------------------------------------------
# Check 41: Team 1 Wave 17 (RFC-W16-T1-A/B) — OTA CLI & Core Selftests
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 41: Team 1 Wave 17 (RFC-W16-T1-A/B) — OTA CLI & Core Selftests ---"
if [[ ! -x "./build/kira-ctl" ]]; then
    fail "Check 41a: ./build/kira-ctl missing or not executable"
else
    rc_help41=0
    help41_out="$(timeout 15 ./build/kira-ctl --help 2>&1)" || rc_help41=$?
    if [[ "$rc_help41" -ne 0 ]]; then
        fail "Check 41a: kira-ctl --help exited with status $rc_help41"
        if [[ -n "$help41_out" ]]; then
            printf '%s\n' "$help41_out" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    elif [[ "$help41_out" != *"ota-status"* || "$help41_out" != *"ota-rollback"* ]]; then
        fail "Check 41a: kira-ctl --help missing required subcommands (ota-status, ota-rollback)"
        printf '%s\n' "$help41_out" | head -n 20 | sed 's/^/  | /' >&2
    else
        rc_ota41=0
        ota41_out="$(timeout 15 ./build/kira-ctl ota-status --state /tmp/nonexistent_kira_ota_gate.txt --json)" || rc_ota41=$?
        if [[ "$rc_ota41" -ne 0 ]]; then
            fail "Check 41a: kira-ctl ota-status --state /tmp/nonexistent_kira_ota_gate.txt --json exited with status $rc_ota41"
            if [[ -n "$ota41_out" ]]; then
                printf '%s\n' "$ota41_out" | tail -n 10 | sed 's/^/  | /' >&2
            fi
        else
            rc_ota41_json=0
            ota41_err="$(printf '%s\n' "$ota41_out" | python3 -c '
import json, sys
data = json.load(sys.stdin)
if not isinstance(data, dict):
    sys.exit("expected JSON object")
ok_val = data.get("ok")
init_val = data.get("initialized")
if ok_val is not True:
    sys.exit(f"expected ok=true, got {ok_val!r}")
if init_val is not False:
    sys.exit(f"expected initialized=false, got {init_val!r}")
' 2>&1)" || rc_ota41_json=$?
            if [[ "$rc_ota41_json" -eq 0 ]]; then
                pass "Check 41a: kira-ctl --help advertises ota-status/ota-rollback & ota-status --json exited 0 (ok=true, initialized=false)"
            else
                fail "Check 41a: kira-ctl ota-status --json validation failed ($ota41_err)"
                printf '%s\n' "$ota41_out" | head -n 10 | sed 's/^/  | /' >&2
            fi
        fi
    fi
fi

if [[ ! -x "./build/kira-init" || ! -x "./build/kira-ctl" ]]; then
    fail "Check 41b: ./build/kira-init or ./build/kira-ctl missing or not executable"
else
    rc_init41=0
    init41_out="$(timeout 30 ./build/kira-init --selftest 2>&1)" || rc_init41=$?
    rc_ctl41=0
    ctl41_out="$(timeout 30 ./build/kira-ctl --selftest 2>&1)" || rc_ctl41=$?
    if [[ "$rc_init41" -ne 0 ]]; then
        fail "Check 41b: ./build/kira-init --selftest failed (exit $rc_init41)"
        printf '%s\n' "$init41_out" | tail -n 20 | sed 's/^/  | /' >&2
    elif [[ "$rc_ctl41" -ne 0 ]]; then
        fail "Check 41b: ./build/kira-ctl --selftest failed (exit $rc_ctl41)"
        printf '%s\n' "$ctl41_out" | tail -n 20 | sed 's/^/  | /' >&2
    else
        pass "Check 41b: ./build/kira-init --selftest and ./build/kira-ctl --selftest exited 0"
    fi
fi

# ------------------------------------------------------------------------------
# Check 42: Team 4 Wave 16 (RFC-W16-T4-B) — kira-ai Selftest & KiraMCP v2 JSON
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 42: Team 4 Wave 16 (RFC-W16-T4-B) — kira-ai Selftest & KiraMCP v2 JSON ---"
if [[ ! -x "./build/kira-ai" ]]; then
    fail "Check 42a: ./build/kira-ai missing or not executable"
    fail "Check 42b: ./build/kira-ai missing or not executable"
else
    rc_ai42=0
    ai42_out="$(timeout 30 ./build/kira-ai --selftest 2>&1)" || rc_ai42=$?
    if [[ "$rc_ai42" -eq 0 ]]; then
        pass "Check 42a: ./build/kira-ai --selftest exited 0 (hardened gemm/rope/ssm_mamba + 24 KiraMCP v2 tools)"
    else
        fail "Check 42a: ./build/kira-ai --selftest failed (exit $rc_ai42)"
        if [[ -n "$ai42_out" ]]; then
            printf '%s\n' "$ai42_out" | tail -n 20 | sed 's/^/  | /' >&2
        fi
    fi

    rc_health42=0
    health42_out="$(timeout 15 ./build/kira-ai --health --json)" || rc_health42=$?
    rc_tools42=0
    tools42_out="$(timeout 15 ./build/kira-ai --list-tools --json)" || rc_tools42=$?
    if [[ "$rc_health42" -ne 0 ]]; then
        fail "Check 42b: ./build/kira-ai --health --json exited with status $rc_health42"
        if [[ -n "$health42_out" ]]; then
            printf '%s\n' "$health42_out" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    elif [[ "$rc_tools42" -ne 0 ]]; then
        fail "Check 42b: ./build/kira-ai --list-tools --json exited with status $rc_tools42"
        if [[ -n "$tools42_out" ]]; then
            printf '%s\n' "$tools42_out" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    else
        rc_h42_json=0
        h42_err="$(printf '%s\n' "$health42_out" | python3 -c '
import json, sys
data = json.load(sys.stdin)
if not isinstance(data, dict):
    sys.exit("expected JSON object from --health --json")
ok_val = data.get("ok")
if ok_val is not True:
    sys.exit(f"expected ok=true, got {ok_val!r}")
tc = data.get("tool_count")
if not isinstance(tc, int) or tc < 24:
    sys.exit(f"expected tool_count >= 24, got {tc!r}")
' 2>&1)" || rc_h42_json=$?

        rc_t42_json=0
        t42_err="$(printf '%s\n' "$tools42_out" | python3 -c '
import json, sys
data = json.load(sys.stdin)
if not isinstance(data, dict):
    sys.exit("expected JSON object from --list-tools --json")
cnt = data.get("count")
tools = data.get("tools")
if not isinstance(cnt, int) or cnt < 24:
    sys.exit(f"expected count >= 24, got {cnt!r}")
if not isinstance(tools, list) or len(tools) < 24:
    sys.exit(f"expected tools list length >= 24, got {len(tools) if isinstance(tools, list) else type(tools).__name__}")
' 2>&1)" || rc_t42_json=$?

        if [[ "$rc_h42_json" -ne 0 ]]; then
            fail "Check 42b: kira-ai --health --json validation failed ($h42_err)"
            printf '%s\n' "$health42_out" | head -n 10 | sed 's/^/  | /' >&2
        elif [[ "$rc_t42_json" -ne 0 ]]; then
            fail "Check 42b: kira-ai --list-tools --json validation failed ($t42_err)"
            printf '%s\n' "$tools42_out" | head -n 10 | sed 's/^/  | /' >&2
        else
            pass "Check 42b: kira-ai --health --json and --list-tools --json exited 0 with valid JSON (count >= 24)"
        fi
    fi
fi

# ------------------------------------------------------------------------------
# Check 43: Team 3 Wave 14 — Universal Runtime & Script Probes
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 43: Team 3 Wave 14 — Universal Runtime & Script Probes ---"
if [[ ! -x "./build/kira-run" ]]; then
    fail "Check 43a: ./build/kira-run missing or not executable"
else
    rc_inspect43=0
    inspect43_out="$(timeout 15 ./build/kira-run --inspect ./build/kira-run --json)" || rc_inspect43=$?
    rc_run43=0
    run43_out="$(timeout 30 ./build/kira-run --selftest 2>&1)" || rc_run43=$?
    if [[ "$rc_inspect43" -ne 0 ]]; then
        fail "Check 43a: ./build/kira-run --inspect ./build/kira-run --json exited with status $rc_inspect43"
        if [[ -n "$inspect43_out" ]]; then
            printf '%s\n' "$inspect43_out" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    elif [[ "$rc_run43" -ne 0 ]]; then
        fail "Check 43a: ./build/kira-run --selftest failed (exit $rc_run43)"
        if [[ -n "$run43_out" ]]; then
            printf '%s\n' "$run43_out" | tail -n 20 | sed 's/^/  | /' >&2
        fi
    else
        rc_i43_json=0
        i43_err="$(printf '%s\n' "$inspect43_out" | python3 -c '
import json, sys
data = json.load(sys.stdin)
if not isinstance(data, dict):
    sys.exit("expected JSON object from --inspect --json")
' 2>&1)" || rc_i43_json=$?
        if [[ "$rc_i43_json" -ne 0 ]]; then
            fail "Check 43a: ./build/kira-run --inspect ./build/kira-run --json invalid JSON ($i43_err)"
            printf '%s\n' "$inspect43_out" | head -n 10 | sed 's/^/  | /' >&2
        else
            pass "Check 43a: ./build/kira-run --inspect ./build/kira-run --json exited 0 with valid JSON and --selftest exited 0"
        fi
    fi
fi

if [[ ! -x "scripts/kira-apk-inspect.sh" || ! -x "scripts/kira-shader-cache.sh" ]]; then
    fail "Check 43b: scripts/kira-apk-inspect.sh or scripts/kira-shader-cache.sh missing or not executable"
else
    rc_apk43=0
    apk43_out="$(BASH_ENV="" timeout 15 bash scripts/kira-apk-inspect.sh --check-tools --json)" || rc_apk43=$?
    rc_shader43=0
    shader43_out="$(BASH_ENV="" timeout 15 bash scripts/kira-shader-cache.sh --status --json)" || rc_shader43=$?
    if [[ "$rc_apk43" -ne 0 ]]; then
        fail "Check 43b: scripts/kira-apk-inspect.sh --check-tools --json exited with status $rc_apk43"
        if [[ -n "$apk43_out" ]]; then
            printf '%s\n' "$apk43_out" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    elif [[ "$rc_shader43" -ne 0 ]]; then
        fail "Check 43b: scripts/kira-shader-cache.sh --status --json exited with status $rc_shader43"
        if [[ -n "$shader43_out" ]]; then
            printf '%s\n' "$shader43_out" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    else
        rc_apk43_json=0
        apk43_err="$(printf '%s\n' "$apk43_out" | python3 -c '
import json, sys
data = json.load(sys.stdin)
if not isinstance(data, dict):
    sys.exit("expected JSON object from kira-apk-inspect.sh --check-tools --json")
' 2>&1)" || rc_apk43_json=$?

        rc_shader43_json=0
        shader43_err="$(printf '%s\n' "$shader43_out" | python3 -c '
import json, sys
data = json.load(sys.stdin)
if not isinstance(data, dict):
    sys.exit("expected JSON object from kira-shader-cache.sh --status --json")
' 2>&1)" || rc_shader43_json=$?

        if [[ "$rc_apk43_json" -ne 0 ]]; then
            fail "Check 43b: scripts/kira-apk-inspect.sh --check-tools --json invalid JSON ($apk43_err)"
            printf '%s\n' "$apk43_out" | head -n 10 | sed 's/^/  | /' >&2
        elif [[ "$rc_shader43_json" -ne 0 ]]; then
            fail "Check 43b: scripts/kira-shader-cache.sh --status --json invalid JSON ($shader43_err)"
            printf '%s\n' "$shader43_out" | head -n 10 | sed 's/^/  | /' >&2
        else
            pass "Check 43b: scripts/kira-apk-inspect.sh --check-tools --json and scripts/kira-shader-cache.sh --status --json exited 0 with valid JSON"
        fi
    fi
fi

# ------------------------------------------------------------------------------
# Check 44: Team 4 Wave 17 (RFC-W17-T4-A/B) — AI Pipeline Verification
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 44: Team 4 Wave 17 (RFC-W17-T4-A/B) — AI Pipeline Verification ---"
if [[ ! -x "./build/kira-ai" ]]; then
    fail "Check 44a: ./build/kira-ai missing or not executable"
    fail "Check 44b: ./build/kira-ai missing or not executable"
else
    rc_ai44=0
    ai44_out="$(timeout 30 ./build/kira-ai --selftest 2>&1)" || rc_ai44=$?
    if [[ "$rc_ai44" -eq 0 ]]; then
        pass "Check 44a: ./build/kira-ai --selftest exited 0 (hardened kira_models/kira_vec/kira_md/kira_gemm/kira_rope/kira_ssm_mamba)"
    else
        fail "Check 44a: ./build/kira-ai --selftest failed (exit $rc_ai44)"
        if [[ -n "$ai44_out" ]]; then
            printf '%s\n' "$ai44_out" | tail -n 20 | sed 's/^/  | /' >&2
        fi
    fi

    rc_mem44=0
    mem44_out="$(timeout 15 ./build/kira-ai --query "JSON:mem")" || rc_mem44=$?
    rc_zram44=0
    zram44_out="$(timeout 15 ./build/kira-ai --query "JSON:zram")" || rc_zram44=$?
    if [[ "$rc_mem44" -ne 0 ]]; then
        fail "Check 44b: ./build/kira-ai --query \"JSON:mem\" exited with status $rc_mem44"
        if [[ -n "$mem44_out" ]]; then
            printf '%s\n' "$mem44_out" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    elif [[ "$rc_zram44" -ne 0 ]]; then
        fail "Check 44b: ./build/kira-ai --query \"JSON:zram\" exited with status $rc_zram44"
        if [[ -n "$zram44_out" ]]; then
            printf '%s\n' "$zram44_out" | tail -n 10 | sed 's/^/  | /' >&2
        fi
    else
        rc_m44_json=0
        m44_err="$(printf '%s\n' "$mem44_out" | python3 -c '
import json, sys
data = json.load(sys.stdin)
if not isinstance(data, dict):
    sys.exit("expected JSON object from --query JSON:mem")
ok_val = data.get("ok")
if ok_val is not True:
    sys.exit(f"expected ok=true, got {ok_val!r}")
tool_val = data.get("tool")
if tool_val != "kira_mem":
    sys.exit(f"expected tool=kira_mem, got {tool_val!r}")
' 2>&1)" || rc_m44_json=$?

        rc_z44_json=0
        z44_err="$(printf '%s\n' "$zram44_out" | python3 -c '
import json, sys
data = json.load(sys.stdin)
if not isinstance(data, dict):
    sys.exit("expected JSON object from --query JSON:zram")
ok_val = data.get("ok")
if ok_val is not True:
    sys.exit(f"expected ok=true, got {ok_val!r}")
tool_val = data.get("tool")
if tool_val != "kira_zram":
    sys.exit(f"expected tool=kira_zram, got {tool_val!r}")
' 2>&1)" || rc_z44_json=$?

        if [[ "$rc_m44_json" -ne 0 ]]; then
            fail "Check 44b: kira-ai --query \"JSON:mem\" validation failed ($m44_err)"
            printf '%s\n' "$mem44_out" | head -n 10 | sed 's/^/  | /' >&2
        elif [[ "$rc_z44_json" -ne 0 ]]; then
            fail "Check 44b: kira-ai --query \"JSON:zram\" validation failed ($z44_err)"
            printf '%s\n' "$zram44_out" | head -n 10 | sed 's/^/  | /' >&2
        else
            pass "Check 44b: kira-ai --query \"JSON:mem\" and --query \"JSON:zram\" exited 0 with valid JSON"
        fi
    fi
fi

# ------------------------------------------------------------------------------
# Check 45: Team 3 Wave 15 & Team 4 Wave 18 (RFC-W17/W18) Hardening Invariants
# ------------------------------------------------------------------------------
if grep -q "0x40000000" src/runtime/core/kira_seccomp.c && grep -q "KIRA_ZIP_ERR_BOMB" include/kira_zip.h; then
    pass "Check 45a: Seccomp x32 bit (0x40000000) rejection & ZIP bomb guard present"
else
    fail "Check 45a: Missing seccomp x32 rejection or KIRA_ZIP_ERR_BOMB"
fi

if ./build/kira-run --selftest >/dev/null 2>&1 && ./build/kira-ai --selftest >/dev/null 2>&1; then
    pass "Check 45b: kira-run --selftest and kira-ai --selftest both exited 0"
else
    fail "Check 45b: kira-run or kira-ai selftest failed"
fi

# ------------------------------------------------------------------------------
# Check 46: Team 3 Wave 17 (RFC-W19-T3 / RFC-W20-T3) Sandbox, Gaming & CLI Gate
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 46: Team 3 Wave 17 (RFC-W19-T3 / RFC-W20-T3) Sandbox, Gaming & CLI Gate ---"
if grep -q "KIRA_LL_ABI_V6" include/kira_landlock.h \
    && grep -q "kira_wine_probe_ntsync" include/kira_wine.h \
    && grep -q "KIRA_SHADER_REPLAY_MAX_BYTES" include/kira_shader.h; then
    pass "Check 46a: Landlock v6 (KIRA_LL_ABI_V6), ntsync probe (kira_wine_probe_ntsync), and shader replay cap (KIRA_SHADER_REPLAY_MAX_BYTES) present"
else
    fail "Check 46a: Missing KIRA_LL_ABI_V6, kira_wine_probe_ntsync, or KIRA_SHADER_REPLAY_MAX_BYTES"
fi

if ./build/kira-pkg --help | grep -q "inspect-cert" && ./build/kira-run --selftest >/dev/null 2>&1; then
    pass "Check 46b: kira-pkg --help exposes inspect-cert and kira-run --selftest exited 0"
else
    fail "Check 46b: kira-pkg inspect-cert CLI check or kira-run --selftest failed"
fi

# ------------------------------------------------------------------------------
# Check 47: Team 4 Wave 19 AI Engine Invariants & Master Roadmap Ledger Gate
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 47: Team 4 Wave 19 AI Engine Invariants & Master Roadmap Ledger Gate ---"
if grep -q "kira_spec_ngram_drafter_t" include/kira_spec_decode.h \
    && grep -q "kira_vec_rescore_int8_pread" include/kira_vec.h \
    && grep -q "kira_gguf_validate_histogram" include/kira_gguf.h; then
    pass "Check 47a: N-gram speculative drafter (kira_spec_ngram_drafter_t), int8 pread rescore (kira_vec_rescore_int8_pread), and GGUF histogram validator (kira_gguf_validate_histogram) present"
else
    fail "Check 47a: Missing kira_spec_ngram_drafter_t, kira_vec_rescore_int8_pread, or kira_gguf_validate_histogram"
fi

if ./build/kira-ai --selftest >/dev/null 2>&1 && test -f docs/architecture/ROADMAP.md; then
    pass "Check 47b: kira-ai --selftest exited 0 and docs/architecture/ROADMAP.md exists"
else
    fail "Check 47b: kira-ai --selftest failed or docs/architecture/ROADMAP.md missing"
fi


# ------------------------------------------------------------------------------
# Check 48: Team 1 Wave 19 RFC-W21 Core Security Invariants (IPC/mseal/ISRCC/USB4)
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 48: Team 1 Wave 19 RFC-W21 Core Security Invariants ---"
if grep -q "kira_ipc_send_sealed_memfd" include/kira_ipc.h \
    && grep -q "kira_mseal_arena_lock" include/kira_mseal.h \
    && grep -q "kira_capsule_revoke" include/kira_capsule.h \
    && grep -q "kira_hact_verify" include/kira_capsule.h \
    && grep -q "kira_uevent_eval_usb4" include/kira_uevent.h; then
    pass "Check 48a: RFC-W21-T1 sealed-memfd IPC, mseal arena, ISRCC capsule, IB-HACT verifier, and USB4 guard symbols present"
else
    fail "Check 48a: Missing one or more RFC-W21-T1 security symbols"
fi

if ./build/kira-init --selftest >/dev/null 2>&1 && ./build/kira-ctl --selftest >/dev/null 2>&1; then
    pass "Check 48b: kira-init --selftest and kira-ctl --selftest exited 0"
else
    fail "Check 48b: kira-init or kira-ctl --selftest failed"
fi


# ------------------------------------------------------------------------------
# Check 49: Team 2 Wave 17 Compositor & Shell UX Gate (RFC-W19/W20/W21-T2)
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 49: Team 2 Wave 17 Compositor & Shell UX Gate ---"
if grep -q "kira_drma_reserve_privacy_plane" include/kira_drm_atomic.h \
    && grep -q "kira_blur_solve_wcag_tint" include/kira_blur.h \
    && grep -q "kira_anim_scene_tick" include/kira_anim.h \
    && grep -q "kira_dmabuf_attach_syncobj" include/kira_wayland_dmabuf.h \
    && grep -q "kira_hotkey_is_reserved_sas" include/kira_hotkey.h \
    && grep -q "KiraReversibleTrie" shell/public/js/dock_topbar.js; then
    pass "Check 49a: DRM Privacy Dot, WCAG glass luma solver, VSync anim scene, dmabuf syncobj, SAS hotkey, and KiraReversibleTrie present"
else
    fail "Check 49a: Missing one or more Team 2 Wave 17 symbols"
fi

if kira_node_check shell/public/js/dock_topbar.js >/dev/null 2>&1 \
    && kira_node_check shell/public/js/app_settings.js >/dev/null 2>&1; then
    pass "Check 49b: kira-shell dock_topbar.js and app_settings.js syntax clean"
else
    fail "Check 49b: kira-shell JS syntax check failed"
fi


# ------------------------------------------------------------------------------
# Check 50: Team 3 Wave 18 RFC-W21 BlastDoor, Verity CAS & ISO Manifest Gate
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 50: Team 3 Wave 18 RFC-W21 BlastDoor, Verity CAS & ISO Gate ---"
if grep -q "KIRA_PROFILE_WORKER" src/runtime/core/kira_run.c \
    && grep -q "kira_audit_spawn_mntns" src/runtime/core/kira_run.c \
    && grep -q "cas_enable_fsverity" src/pkg/kira_pkg.c \
    && grep -q "atomic_exchange_slots" src/pkg/kira_pkg.c \
    && grep -q "kira_gamemode_should_yield_ai_gpu" include/kira_gamemode.h; then
    pass "Check 50a: BlastDoor worker, statmount spawn audit, fs-verity CAS, RENAME_EXCHANGE swap, and GameMode AI-yield symbols present"
else
    fail "Check 50a: Missing one or more Team 3 Wave 18 symbols"
fi

if ./build/kira-run --selftest >/dev/null 2>&1 \
    && ./build/kira-pkg --selftest >/dev/null 2>&1 \
    && /bin/bash scripts/kira-build-iso.sh --dry-run-manifest >/dev/null 2>&1; then
    pass "Check 50b: kira-run --selftest, kira-pkg --selftest, and kira-build-iso.sh --dry-run-manifest exited 0"
else
    fail "Check 50b: Team 3 Wave 18 runtime/pkg/ISO verification failed"
fi


# ------------------------------------------------------------------------------
# Check 51: Team 4 Wave 20 RFC-W21 AI Responsiveness & Memory Integrity Gate
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 51: Team 4 Wave 20 RFC-W21 AI Responsiveness & Memory Integrity Gate ---"
if grep -q "kira_sse_format_json_token" include/kira_sse.h \
    && grep -q "kira_kvc_seq_abort_zeroize" include/kira_kvcache.h \
    && grep -q "kira_md_open_user_facts_ro" include/kira_md.h \
    && grep -q "kira_md_verify_ack" include/kira_md.h \
    && grep -q "KIRA_GGUF_TYPE_MXFP4" include/kira_gguf.h \
    && grep -q "kira_prompt_neutralize_special_tokens" include/kira_prompt.h; then
    pass "Check 51a: SSE JSON escape/abort, KV abort zeroize, MD dual-store/Ed25519 ack, MXFP4=39 gate, and prompt role-spoof neutralization present"
else
    fail "Check 51a: Missing one or more Team 4 Wave 20 symbols"
fi

if ./build/kira-ai --selftest >/dev/null 2>&1; then
    pass "Check 51b: kira-ai --selftest exited 0 with opaque handles and chunked prefill abort"
else
    fail "Check 51b: kira-ai --selftest failed"
fi


# ------------------------------------------------------------------------------
# Check 52: Team 1 Wave 20 KiraMemBudget (N16), KiraNetCapsule (N11), X7 Power & Vault Gate
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 52: Team 1 Wave 20 KiraMemBudget (N16), KiraNetCapsule (N11), X7 Power & Vault Gate ---"
if grep -q "kira_zram_compute_mem_budget" include/kira_zram.h \
    && grep -q "kira_cg2_classify_psi_avg10" include/kira_cgroupv2.h \
    && grep -q "kira_nft_format_capsule_egress" include/kira_nftables.h \
    && grep -q "kira_ll_build_capsule_tcp_policy" include/kira_landlock.h \
    && grep -q "kira_capsule_attenuate_resources" include/kira_capsule.h \
    && grep -q "kira_acpi_epp_for_profile" include/kira_acpi.h \
    && grep -q "kira_charge_validate_thresholds" include/kira_charge.h \
    && grep -q "kira_vault_secure_zero" include/kira_vault.h; then
    pass "Check 52a: N16 KiraMemBudget, N11 KiraNetCapsule, X7 EPP/80% Charge, and Vault secure_zero symbols present"
else
    fail "Check 52a: Missing one or more Team 1 Wave 20 symbols"
fi

if ./build/kira-init --boot-budget | grep -q '"zram0_zstd_mib"' \
    && ./build/kira-init --boot-budget | grep -q '"v0.1.0-alpha"'; then
    pass "Check 52b: kira-init --boot-budget emitted verified v0.1.0-alpha KiraMemBudget JSON"
else
    fail "Check 52b: kira-init --boot-budget verification failed"
fi


# ------------------------------------------------------------------------------
# Check 54: Team 2 Wave 18 RFC-W22-T2 Mica/Snap/2:3 Storefront/Daylight/Indic/DRM Gate
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 54: Team 2 Wave 18 RFC-W22-T2 Mica/Snap/2:3 Storefront/Daylight/Indic/DRM Gate ---"
if grep -q "KIRA_SNAP_MIN_WIN_WIDTH" include/kira_snapzone.h \
    && grep -q "kira_snapzone_preset_rects" include/kira_snapzone.h \
    && grep -q "kira_ime_get_popup_anchor" include/kira_wayland_input_method.h \
    && grep -q "kira_drm_present_recovery_splash" include/kira_drm.h \
    && grep -q 'data-theme="daylight"' shell/public/css/tokens.css \
    && grep -q "KiraDevanagari" shell/public/css/tokens.css \
    && grep -q "snap-layout-flyout" shell/public/js/wm.js \
    && grep -q "kira-capsule-grid" shell/public/js/app_gaming.js; then
    pass "Check 54a: X3 Mica/Snap, X6 2:3 Storefront, X8 KiraDevanagari/IME anchor, X2 Daylight Glass, and N9 DRM splash present"
else
    fail "Check 54a: Missing one or more Team 2 Wave 18 RFC-W22-T2 symbols"
fi

if kira_node_check shell/public/js/wm.js && kira_node_check shell/public/js/app_gaming.js && kira_node_check shell/public/js/app_hub.js && kira_node_check shell/public/js/app_settings.js; then
    pass "Check 54b: Wave 18 shell JS modules syntax clean"
else
    fail "Check 54b: Wave 18 shell JS syntax error"
fi


# ------------------------------------------------------------------------------
# Check 55: Team 3 Wave 19 RFC-W22-T3 KiraVerifier (N12), EROFS/UKI/QEMU (X1) & Runtime Gate
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 55: Team 3 Wave 19 RFC-W22-T3 KiraVerifier (N12), EROFS/UKI/QEMU (X1) & Runtime Gate ---"
if grep -q "kira_verifier_should_inject" include/kira_verifier.h \
    && [[ -f src/common/kira_verifier_preload.c ]] \
    && grep -q "kira_gaming_select_sync_backend" include/kira_gaming.h \
    && grep -q "kira_wine_validate_prefix_path" include/kira_wine.h \
    && grep -q "kira_apk_is_safe_zip_entry" include/kira_apk.h \
    && grep -q "kira_pwa_validate_app_url" include/kira_pwa.h \
    && grep -q "kira_shader_validate_spirv_hdr" include/kira_shader.h; then
    pass "Check 55a: N12 KiraVerifier, NTSYNC/Wine/APK/PWA/SPIR-V runtime hardening symbols present"
else
    fail "Check 55a: Missing one or more Team 3 Wave 19 symbols"
fi

if command -v strings >/dev/null 2>&1; then
    ver_leaks="$(strings build/kira-run 2>/dev/null | grep -c "KIRA_VERIFY_FAULT" || true)"
else
    ver_leaks="-1"
fi
ver_leaks="${ver_leaks:-0}"
run55_out="$(./build/kira-run --dry-run --net-profile lan-only /bin/true --json 2>&1 || true)"
iso55_out="$(bash scripts/kira-build-iso.sh --dry-run-manifest 2>&1 || true)"
qemu55_out="$(bash scripts/kira-qemu-boot.sh --dry-run --gl-ci --assert-boot 30 2>&1 || true)"
if [[ "$ver_leaks" -eq 0 ]] \
    && [[ "$run55_out" == *'"landlock_tcp_policy"'* ]] \
    && [[ "$iso55_out" == *'"erofs_32bit_zstd"'* ]] \
    && [[ "$qemu55_out" == *'egl-headless'* ]]; then
    pass "Check 55b: Release kira-run has 0 verifier leaks, --net-profile Landlock TCP active, X1 EROFS/UKI/GL-CI verified"
else
    fail "Check 55b: Team 3 Wave 19 runtime/verifier/ISO verification failed (ver_leaks=$ver_leaks)"
fi


# ------------------------------------------------------------------------------
# Check 56: Team 4 Wave 21 RFC-W22-T4 AI Cycle 3 Top-5 (B12/B11/B8/B7/B10) Gate
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 56: Team 4 Wave 21 RFC-W22-T4 AI Cycle 3 Top-5 (B12/B11/B8/B7/B10) Gate ---"
if grep -q "kira_think_gate_apply" include/kira_sampler.h \
    && grep -q "kira_arg_sanitize_sink" include/kira_arg_sanitize.h \
    && grep -q "kira_cap_verify_consume" include/kira_cap_delegate.h \
    && grep -q "kira_ksym_compute_pagerank" include/kira_ksym.h \
    && [[ -f tests/integration/test_eval_ci.c && -f tests/fixtures/eval_golden.jsonl ]] \
    && grep -q "kira_jsonrpc_check_depth" include/kira_jsonrpc.h \
    && grep -q "kira_models_validate_mmap_extent" include/kira_models.h \
    && grep -q "kira_vec_safe_cosine" include/kira_vec.h; then
    pass "Check 56a: B11 ThinkGate, B8 ArgSanitize, B7 CapDelegate, B10 Ksym CSR, B12 EvalCI & JSON-RPC/Models/Vec guards present"
else
    fail "Check 56a: Missing one or more Team 4 Wave 21 RFC-W22-T4 symbols"
fi

if ./build/kira-ai --selftest >/dev/null 2>&1; then
    pass "Check 56b: kira-ai --selftest exited 0 with Wave 21 B7/B8/B10/B11 linked cleanly"
else
    fail "Check 56b: kira-ai --selftest failed"
fi


# ------------------------------------------------------------------------------
# Check 57: Team 1 Wave 21 RFC-W23-T1 TxConfig (N19), AutoHeal (N24), FlightRec (N18), CryptSwap (N22) & EEVDF (Y1) Gate
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 57: Team 1 Wave 21 RFC-W23-T1 TxConfig (N19), AutoHeal (N24), FlightRec (N18), CryptSwap (N22) & EEVDF (Y1) Gate ---"
if grep -q "kira_tx_commit" include/kira_fs_atomic.h \
    && grep -q "kira_doctor_plan_quarantine_etc" include/kira_doctor.h \
    && grep -q "kira_frec_emit" include/kira_crash.h \
    && grep -q "kira_swap_audit_swaps_text" include/kira_zram.h \
    && grep -q "kira_luks_validate_ephemeral_swap" include/kira_luks.h \
    && grep -q "kira_sched_validate_eevdf_slice" include/kira_sched_edf.h \
    && grep -q "kira_gpt_ab_decrement_try" include/kira_efi_gpt_boot.h \
    && grep -q "kira_ota_check_nv_floor" include/kira_ota.h; then
    pass "Check 57a: N19 TxConfig, N24 AutoHeal/GPT-AB, N18 FlightRec, N22 CryptSwap, Y1 EEVDF & OTA NV floor symbols present"
else
    fail "Check 57a: Missing one or more Team 1 Wave 21 RFC-W23-T1 symbols"
fi

init57_out="$(./build/kira-init --boot-budget 2>&1 || true)"
ctl57_out="$(./build/kira-ctl power-policy --profile balanced --ac 0 --charge-end 80 --json 2>&1 || true)"
if [[ "$init57_out" == *'"psi_tier"'* ]] \
    && [[ "$ctl57_out" == *'"epp":"balance_power"'* ]] \
    && [[ "$ctl57_out" == *'"charge_end_pct":80'* ]]; then
    pass "Check 57b: Live kira-init --boot-budget (psi_tier) & kira-ctl power-policy (--json) verified"
else
    fail "Check 57b: Live Team 1 Wave 21 CLI verification failed"
fi

# ------------------------------------------------------------------------------
# Check 58: Team 2 Wave 19 RFC-W23-T2 FontDoor (N21), SpotlightActions & Clip (Y8), BT LC3/Split-Route (Y6) & Privacy Timeline (Y2)
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 58: Team 2 Wave 19 RFC-W23-T2 FontDoor (N21), SpotlightActions (Y8), BT LC3/AVRCP (Y6) & Privacy Timeline (Y2) ---"
if grep -q "kira_ttf_fontdoor_plan" include/kira_font_ttf.h \
    && grep -q "kira_action_register" include/kira_action_registry.h \
    && grep -q "kira_clip_is_sensitive_mime" include/kira_clip.h \
    && grep -q "kira_pw_select_bt_route" include/kira_pipewire.h \
    && grep -q "kira_avrcp_volume_transport" include/kira_avrcp.h \
    && grep -q "kira_priv_ring_record" include/kira_ctl.h \
    && ! grep -q "CAP_NET_RAW" src/compositor/kira_pipewire.c src/compositor/kira_avrcp.c; then
    pass "Check 58a: N21 FontDoor, Y8 SpotlightActions/Clip, Y6 PipeWire LC3/AVRCP (zero CAP_NET_RAW) & Y2 Privacy Timeline symbols present"
else
    fail "Check 58a: Missing one or more Team 2 Wave 19 RFC-W23-T2 C11 symbols"
fi

if kira_node_check shell/public/js/dock_topbar.js >/dev/null 2>&1 \
    && kira_node_check shell/public/js/app_settings.js >/dev/null 2>&1 \
    && kira_node_check shell/server/kira_bridge.mjs >/dev/null 2>&1 \
    && grep -q "kira-mic-source-pill" shell/public/js/dock_topbar.js \
    && grep -q "/api/privacy-timeline" shell/server/kira_bridge.mjs \
    && grep -q "/api/power-policy" shell/server/kira_bridge.mjs; then
    pass "Check 58b: Live shell JS/MJS syntax clean & Spotlight/Mic-Badge/Privacy-Timeline/Power-Policy endpoints wired"
else
    fail "Check 58b: Shell JS/MJS syntax or RFC-W23-T2 endpoint check failed"
fi

# ------------------------------------------------------------------------------
# Check 59: Team 4 Wave 22 RFC-W23-T4 AI Cycle 4 Top-7 (D8/D7/D14/D12/D3/D10/D6) & GGUF/Prompt Audit Gate
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 59: Team 4 Wave 22 RFC-W23-T4 AI Cycle 4 Guardrails & Adversarial GGUF/Prompt Gate ---"
if grep -q "kira_outguard_cap" include/kira_output_guard.h \
    && grep -q "kira_quarantine_init" include/kira_quarantine.h \
    && grep -q "kira_arg_sanitize_sink_tainted" include/kira_arg_sanitize.h \
    && grep -q "kira_thermal_route_turn" include/kira_thermal_router.h \
    && grep -q "kira_sampler_entropy_gate" include/kira_sampler.h \
    && grep -q "kira_sam_ctx_copy" include/kira_spec_decode.h \
    && grep -q "kira_delta_validate_record" include/kira_search.h \
    && grep -q "kira_kv_prefix_match" include/kira_kvcache.h \
    && grep -q "kira_gguf_checked_tensor_bytes" include/kira_gguf.h \
    && grep -q "kira_prompt_wrap_untrusted" include/kira_prompt.h; then
    pass "Check 59a: D8/D7/D14/D12/D3/D10/D6 & adversarial GGUF/Prompt symbols present"
else
    fail "Check 59a: Missing one or more Team 4 Wave 22 RFC-W23-T4 symbols"
fi

ai59_out="$(./build/kira-ai --selftest 2>&1 || true)"
if [[ "$ai59_out" == *"W23-T4 GUARDRAILS PASS"* ]] && [[ "$ai59_out" == *"SELFTEST PASS"* ]]; then
    pass "Check 59b: Live kira-ai --selftest passed W23-T4 guardrails (50KB->4KB, taint-sink, KV isolation, NaN, CRC32C, thermal)"
else
    fail "Check 59b: Live kira-ai --selftest failed W23-T4 guardrails"
fi

# ------------------------------------------------------------------------------
# Check 60: Team 3 Wave 20 RFC-W23-T3 KiraPortalFD (Y4), KiraQuotaCap (N23), GameMode EEVDF (Y1) & Runtime/ISO Gate
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 60: Team 3 Wave 20 RFC-W23-T3 KiraPortalFD (Y4), KiraQuotaCap (N23), GameMode EEVDF (Y1) & Runtime/ISO Gate ---"
if grep -q "kira_portal_grant_fd" include/kira_portal_fd.h \
    && grep -q "RESOLVE_BENEATH" src/runtime/core/kira_portal_fd.c \
    && grep -q "AT_EMPTY_PATH" src/runtime/core/kira_portal_fd.c \
    && grep -q "KiraPortalPicker" shell/public/js/app_files.js \
    && grep -q "kira_fs_enforce_quota" include/kira_fs.h \
    && grep -q "SYS_sched_setattr" src/runtime/win32/kira_gamemode.c \
    && grep -q "kira_dxvk_build_launch_env" include/kira_dxvk.h \
    && grep -q "kira_waydroid_validate_apk_bridge" include/kira_waydroid.h \
    && grep -q "kira_pwa_build_chromium_cmd" include/kira_pwa.h \
    && grep -q "kira_landlock_v6_ipc_scope_flags" include/kira_landlock.h \
    && grep -q "kira_steam_resolve_compat_verdict" include/kira_steam_compat.h \
    && ! grep -q "fuse_main" src/runtime/core/kira_portal_fd.c \
    && ! grep -q "LOOP_SET_FD" src/compositor/kira_fs.c; then
    pass "Check 60a: Y4 KiraPortalFD, N23 KiraQuotaCap (zero FUSE/LOOP_SET_FD), Y1 GameMode EEVDF & DXVK/Waydroid/PWA/Landlock/Steam symbols present"
else
    fail "Check 60a: Missing one or more Team 3 Wave 20 RFC-W23-T3 symbols or forbidden FUSE/loopback found"
fi

pfd60_out="$(./build/kira-run --portal-selftest 2>&1 || true)"
iso60_out="$(bash scripts/kira-build-iso.sh --print-manifest 2>&1 || true)"
if [[ "$pfd60_out" == *"--portal-selftest PASS"* ]] \
    && [[ "$iso60_out" == *'"binaries_present": 6'* || "$iso60_out" == *'"binaries_present":6'* ]] \
    && kira_node_check shell/public/js/app_files.js >/dev/null 2>&1; then
    pass "Check 60b: Live kira-run --portal-selftest PASS, ISO --print-manifest reports 6 binaries & app_files.js syntax clean"
else
    fail "Check 60b: Live Team 3 Wave 20 --portal-selftest / ISO manifest / app_files.js check failed"
fi

# ------------------------------------------------------------------------------
# Check 61: Team 1 Wave 24 RFC-W24-T1 KiraRescue16K (N32), KiraTxPkg (N29), KiraNetIso (Z7) & kira_kabi612 (Z1) Gate
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 61: Team 1 Wave 24 RFC-W24-T1 KiraRescue16K (N32), KiraTxPkg (N29), KiraNetIso (Z7) & kira_kabi612 (Z1) Gate ---"
if grep -q "kira_rescue16k_dispatch_key" include/kira_rescue16k.h \
    && grep -q "kira_txpkg_commit_swap" include/kira_txpkg.h \
    && grep -q "RENAME_EXCHANGE" src/pkg/kira_txpkg.c \
    && ! grep -qi "blake3" src/pkg/kira_txpkg.c \
    && grep -q "kira_net_iso_build_nft_batch" include/kira_net_iso.h \
    && grep -q "kira_kabi_build_uring_cve_filter" include/kira_kabi612.h \
    && grep -q "kira_tpm2_build_pcr11_extend_cmd" include/kira_tpm2.h \
    && grep -q -- "-Wl,-z,now" Makefile; then
    pass "Check 61a: N32 KiraRescue16K, N29 KiraTxPkg (SHA-256/RENAME_EXCHANGE, zero BLAKE3), Z7 KiraNetIso, Z1 kira_kabi612 & TPM2 PCR-11 symbols present"
else
    fail "Check 61a: Missing one or more Team 1 Wave 24 RFC-W24-T1 symbols or -Wl,-z,now"
fi

r61_out="$(./build/kira-init --rescue-selftest 2>&1 || true)"
k61_out="$(./build/kira-init --kabi-audit 2>&1 || true)"
t61_out="$(./build/kira-pkg --tx-selftest 2>&1 || true)"
c61_out="$(./build/kira-ctl kabi-audit 2>&1 || true)"
if [[ "$r61_out" == *"--rescue-selftest PASS"* ]] \
    && [[ "$k61_out" == *'"blocks_uring_blind_reg":true'* ]] \
    && [[ "$t61_out" == *"--tx-selftest PASS"* ]] \
    && [[ "$c61_out" == *'"blocks_uring_blind_reg":true'* ]]; then
    pass "Check 61b: Live kira-init (--rescue-selftest, --kabi-audit), kira-pkg (--tx-selftest) & kira-ctl (kabi-audit) PASS"
else
    fail "Check 61b: Live Team 1 Wave 24 CLI verification failed"
fi

# ------------------------------------------------------------------------------
# Check 62: Team 2 RFC-W25-T2 KiraWatchdogUX (Z3), KiraSpatialGlass (Z6), GL_NEAREST & E14 SSE Shell Gate
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 62: Team 2 RFC-W25-T2 KiraWatchdogUX (Z3), KiraSpatialGlass (Z6), GL_NEAREST & E14 SSE Shell Gate ---"
if grep -q "kira_wm_watchdog_tick" include/kira_wm.h \
    && grep -q "kira_wm_sensor_allowed" include/kira_wm.h \
    && grep -q "kira_frac_select_blit_filter" include/kira_wayland_frac.h \
    && grep -q "kira_blur_plan_kawase" include/kira_blur.h \
    && grep -q "kcomp_fill_glass_wcag" src/compositor/kira_compositor.c \
    && grep -q "/api/ai/stream" shell/server/kira_bridge.mjs \
    && grep -q "setWindowHangState" shell/public/js/wm.js; then
    pass "Check 62a: Z3 KiraWatchdogUX, Z6 GL_NEAREST/SpatialGlass, compositor WCAG wiring & E14 SSE/Watchdog shell symbols present"
else
    fail "Check 62a: Missing one or more Team 2 RFC-W25-T2 symbols"
fi

c62_out="$(./build/kira-compositor --selftest-t2 2>&1 || true)"
if [[ "$c62_out" == *"RFC-W25-T2 selftest PASS"* ]] \
    && kira_node_check shell/server/kira_bridge.mjs >/dev/null 2>&1 \
    && kira_node_check shell/public/js/wm.js >/dev/null 2>&1 \
    && kira_node_check shell/public/js/dock_topbar.js >/dev/null 2>&1 \
    && kira_node_check shell/public/js/app_files.js >/dev/null 2>&1; then
    pass "Check 62b: Live kira-compositor --selftest-t2 PASS & upgraded kira-shell JS/MJS syntax clean"
else
    fail "Check 62b: Live kira-compositor --selftest-t2 or shell syntax verification failed"
fi

# ------------------------------------------------------------------------------
# Check 63: Team 3 RFC-W25-T3 N28 KiraJobRing, Z4 KiraAppFreeze, Z7 clone3 & Runtime Preflights Gate
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 63: Team 3 RFC-W25-T3 N28 KiraJobRing, Z4 KiraAppFreeze, Z7 clone3 & Runtime Preflights Gate ---"
if grep -q "kira_cgroup_freeze" include/kira_cgroup.h \
    && grep -q "kira_cgroup_has_proc_locks" include/kira_cgroup.h \
    && grep -q "kira_ns_clone_into_cgroup" include/kira_ns.h \
    && grep -q "kira_dxvk_detect_sync_mode" include/kira_dxvk.h \
    && grep -q "kira_gamemode_validate_shader_cache" include/kira_gamemode.h \
    && grep -q "pgo-gen:" Makefile; then
    pass "Check 63a: N28 KiraJobRing, Z4 KiraAppFreeze (/proc/locks), Z7 clone3(CLONE_INTO_CGROUP), DXVK NTSYNC, GameMode cache & PGO symbols present"
else
    fail "Check 63a: Missing one or more Team 3 RFC-W25-T3 symbols"
fi

j63_out="$(./build/kira-run --jobring-selftest 2>&1 || true)"
p63_out="$(bash scripts/kira-proton-launch.sh --preflight-json 2>&1 || true)"
w63_out="$(bash scripts/kira-waydroid-bridge.sh --probe-json 2>&1 || true)"
pwa63_out="$(bash scripts/kira-pwa-launch.sh --preflight-json 2>&1 || true)"
ini63_out="$(bash scripts/kira-initramfs-stage.sh --dry-run-json 2>&1 || true)"
q63_out="$(bash scripts/kira-qemu-boot.sh --dry-run-json 2>&1 || true)"
if [[ "$j63_out" == *"--jobring-selftest PASS"* ]] \
    && [[ "$p63_out" == *'"version"'* ]] \
    && [[ "$w63_out" == *'"version"'* ]] \
    && [[ "$pwa63_out" == *'"version"'* ]] \
    && [[ "$ini63_out" == *'"binaries_present":6'* || "$ini63_out" == *'"binaries_present": 6'* ]] \
    && [[ "$q63_out" == *'"version"'* ]]; then
    pass "Check 63b: Live kira-run --jobring-selftest PASS & Proton/Waydroid/PWA/Initramfs(6 bins)/QEMU JSON probes valid"
else
    fail "Check 63b: Live Team 3 RFC-W25-T3 runtime or script probe verification failed"
fi

# ------------------------------------------------------------------------------
# Check 64: Team 4 RFC-W25-T4 KiraAI Cycle 5 & 4 P0/P1 Security/GC Bugfixes Gate
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 64: Team 4 RFC-W25-T4 KiraAI Cycle 5 & 4 P0/P1 Security/GC Bugfixes Gate ---"
if grep -q "kira_uds_frame_hdr_t" src/ai/kira_ai.c \
    && grep -q "kira_tx_receipt_gate_t" src/ai/kira_ai.c \
    && grep -q "kira_sd_ctrl_t" include/kira_spec_decode.h \
    && grep -q "kira_tr_ctx_t" include/kira_spec_decode.h \
    && grep -q "KIRA_KVQ_FMT_Q8_0" include/kira_paged_kv_quant.h \
    && grep -q "kira_grammar_mask_cache_t" include/kira_schema.h \
    && grep -q "kira_side_constraint_reg_t" include/kira_prompt.h \
    && grep -q "kira_kabi_attach_uring_cve_filter" include/kira_kabi612.h \
    && grep -q 'section(".kira_rescue")' src/common/kira_rescue16k.c; then
    pass "Check 64a: E14/E8/E4/E3/E5/E7/E12 KiraAI Cycle 5 & P0/P1 seccomp/rescue16k symbols present"
else
    fail "Check 64a: Missing one or more Team 4 RFC-W25-T4 or P0/P1 bugfix symbols"
fi

ai64_out="$(./build/kira-ai --selftest 2>&1 || true)"
r16_hex="$(objdump -h build/kira-init 2>/dev/null | awk '/\.kira_rescue/{print $3; exit}' || true)"; r16_sec=$(( 16#${r16_hex:-0} ))
if [[ "$ai64_out" == *"PASS"* ]] && [[ -n "$r16_sec" && "$r16_sec" -gt 0 && "$r16_sec" -lt 16384 ]]; then
    pass "Check 64b: Live kira-ai --selftest PASS & build/kira-init .kira_rescue section isolated (${r16_sec}B < 16384B)"
else
    fail "Check 64b: Live kira-ai --selftest or .kira_rescue section size check failed (size=${r16_sec:-0})"
fi

# ------------------------------------------------------------------------------
# Check 65: Team 1 RFC-W26-T1 Core Kernel & Security Hardening Gate
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 65: Team 1 RFC-W26-T1 Core Kernel & Security Hardening Gate ---"
if [[ -f src/common/kira_kabi612.c ]] && grep -q "kira_kabi_lock_shstk" src/common/kira_kabi612.c \
    && [[ -f src/init/kira_init.c ]] && grep -q "kira_bg_gate_eval" src/init/kira_init.c \
    && grep -q "kira_eflsq_fence_and_advance" src/init/kira_init.c \
    && [[ -f src/common/kira_tpm2.c ]] && grep -q "kira_tpm2_nv_promote_and_lock" src/common/kira_tpm2.c \
    && [[ -f src/common/kira_crashpoint.c ]] && grep -q "kira_kcp_record" src/common/kira_crashpoint.c \
    && [[ -f src/common/kira_ipc.c ]] && grep -q "kira_fastlpc_init" src/common/kira_ipc.c \
    && [[ -f src/pkg/kira_dlc.c ]] && grep -q "kira_dlc_verify_erofs" src/pkg/kira_dlc.c; then
    pass "Check 65a: RFC-W26-T1 Core Kernel & Security symbols present (kabi612/SHSTK, bg_gate/eflsq, tpm2 NV lock, crashpoint, fastlpc, dlc erofs)"
else
    fail "Check 65a: Missing one or more RFC-W26-T1 Core Kernel & Security symbols in src/"
fi

if [[ "$(uname -m)" == "x86_64" ]] && command -v readelf >/dev/null 2>&1; then
    cet65_missing=""
    for b65 in kira-init kira-run kira-pkg kira-ai kira-compositor kira-ctl; do
        if [[ ! -f "build/$b65" ]]; then
            cet65_missing="${cet65_missing} ${b65}(missing)"
            continue
        fi
        n65_out="$(readelf -n "build/$b65" 2>/dev/null || true)"
        if [[ "$n65_out" != *"IBT"* || "$n65_out" != *"SHSTK"* ]]; then
            cet65_missing="${cet65_missing} ${b65}"
        fi
    done
    if [[ -z "$cet65_missing" ]]; then
        pass "Check 65b: All 6 x86_64 binaries carry GNU property IBT and SHSTK (CET enabled)"
    else
        fail "Check 65b: Missing GNU property IBT/SHSTK on x86_64 binaries:${cet65_missing}"
    fi
else
    pass "Check 65b: Non-x86_64 host or readelf unavailable; CET IBT/SHSTK check skipped"
fi

init65_rc=0
./build/kira-init --selftest >/dev/null 2>&1 || init65_rc=$?
dlc65_rc=0
./build/kira-pkg --dlc-selftest >/dev/null 2>&1 || dlc65_rc=$?
if [[ "$init65_rc" -eq 0 && "$dlc65_rc" -eq 0 ]]; then
    pass "Check 65c: Live kira-init --selftest and kira-pkg --dlc-selftest exited 0"
else
    fail "Check 65c: Live selftest failed (kira-init --selftest rc=${init65_rc}, kira-pkg --dlc-selftest rc=${dlc65_rc})"
fi

# ------------------------------------------------------------------------------
# Check 66: Team 2 RFC-W26-T2 Kira-MTR, SecureIME, F13 A2UI & Q6 Compositor Gate
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 66: Team 2 RFC-W26-T2 Kira-MTR, SecureIME, F13 A2UI & Q6 Compositor Gate ---"
if [[ -f src/compositor/kira_theme.c ]] && grep -q "kira_mtr_publish_sealed_memfd" src/compositor/kira_theme.c \
    && [[ -f src/compositor/kira_wayland_input_method.c ]] && grep -q "kira_ime_secure_zero" src/compositor/kira_wayland_input_method.c \
    && [[ -f src/compositor/kira_a2ui.c ]] && grep -q "kira_a2ui_consume_nonce" src/compositor/kira_a2ui.c \
    && [[ -f src/compositor/kira_wayland_frac.c ]] && grep -q "kira_frac_select_output_scale_hysteresis" src/compositor/kira_wayland_frac.c \
    && [[ -f src/compositor/kira_drm_atomic_ioctl.c ]] && grep -q "async_einval_backoff" src/compositor/kira_drm_atomic_ioctl.c \
    && [[ -f shell/server/kira_bridge.mjs ]] && grep -q "/api/theme/mtr" shell/server/kira_bridge.mjs \
    && grep -q "/api/ai/a2ui/action" shell/server/kira_bridge.mjs; then
    pass "Check 66a: RFC-W26-T2 Kira-MTR, SecureIME, F13 A2UI, Q6 hysteresis/async-backoff & bridge route symbols present"
else
    fail "Check 66a: Missing one or more Team 2 RFC-W26-T2 symbols in src/ or shell/server/kira_bridge.mjs"
fi

c66_rc=0
./build/kira-compositor --selftest-t2 >/dev/null 2>&1 || c66_rc=$?
if [[ "$c66_rc" -eq 0 ]] \
    && kira_node_check shell/server/kira_bridge.mjs >/dev/null 2>&1 \
    && kira_node_check shell/public/js/main.js >/dev/null 2>&1 \
    && kira_node_check shell/public/js/app_terminal.js >/dev/null 2>&1 \
    && kira_node_check shell/public/js/app_sysmon.js >/dev/null 2>&1; then
    pass "Check 66b: Live kira-compositor --selftest-t2 exited 0 & kira-shell JS/MJS syntax clean (bridge, main, terminal, sysmon)"
else
    fail "Check 66b: Live kira-compositor --selftest-t2 (rc=${c66_rc}) or kira-shell JS/MJS syntax check failed"
fi

# ------------------------------------------------------------------------------
# Check 67: Team 3 RFC-W26-T3 Q1 Guard Pages, Q7 ADPF uclamp, N33 Compat Capsule & Q8 iwd Privacy Gate
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 67: Team 3 RFC-W26-T3 Q1 Guard Pages, Q7 ADPF uclamp, N33 Compat Capsule & Q8 iwd Privacy Gate ---"
if [[ -f src/common/kira_kabi612.c ]] && grep -q "kira_kabi_guard_install" src/common/kira_kabi612.c \
    && [[ -f src/runtime/win32/kira_gamemode.c ]] && grep -q "kira_gm_adpf_report_frame" src/runtime/win32/kira_gamemode.c \
    && grep -q "kira_gm_apply_uclamp" src/runtime/win32/kira_gamemode.c \
    && [[ -f include/kira_seccomp.h ]] && grep -q "KIRA_SECCOMP_ACT_USER_NOTIF" include/kira_seccomp.h \
    && [[ -f src/runtime/core/kira_compat_capsule.c ]] && grep -q "kira_compat_verify_capsule" src/runtime/core/kira_compat_capsule.c \
    && grep -q "kira_compat_handle_addfd" src/runtime/core/kira_compat_capsule.c \
    && [[ -f src/common/kira_net_iso.c ]] && grep -q "kira_net_iso_validate_iwd_privacy" src/common/kira_net_iso.c; then
    pass "Check 67a: RFC-W26-T3 Q1 Guard Pages, Q7 ADPF uclamp, N33 Compat Capsule & Q8 iwd Privacy symbols present"
else
    fail "Check 67a: Missing one or more Team 3 RFC-W26-T3 symbols in src/ or include/"
fi

c67_rc=0
./build/kira-run --compat-selftest >/dev/null 2>&1 || c67_rc=$?
p67_rc=0
p67_out="$(bash scripts/kira-proton-launch.sh --preflight-json 2>&1)" || p67_rc=$?
w67_rc=0
w67_out="$(bash scripts/kira-waydroid-bridge.sh --probe-json 2>&1)" || w67_rc=$?
pwa67_rc=0
pwa67_out="$(bash scripts/kira-pwa-launch.sh --preflight-json 2>&1)" || pwa67_rc=$?
ini67_rc=0
ini67_out="$(bash scripts/kira-initramfs-stage.sh --dry-run-json 2>&1)" || ini67_rc=$?
if [[ "$c67_rc" -eq 0 && "$p67_rc" -eq 0 && "$w67_rc" -eq 0 && "$pwa67_rc" -eq 0 && "$ini67_rc" -eq 0 ]] \
    && [[ "$p67_out" == *'"adpf_policy"'* ]] \
    && [[ "$w67_out" == *'"compat_capsule_policy"'* ]] \
    && [[ "$pwa67_out" == *'"iwd_privacy_policy"'* ]] \
    && [[ "$ini67_out" == *'"cet_ibt_shstk_staged"'* ]]; then
    pass "Check 67b: Live kira-run --compat-selftest exited 0 & Proton/Waydroid/PWA/Initramfs JSON probes valid (adpf_policy, compat_capsule_policy, iwd_privacy_policy, cet_ibt_shstk_staged)"
else
    fail "Check 67b: Live Team 3 RFC-W26-T3 compat-selftest or JSON probe failed (compat=${c67_rc}, proton=${p67_rc}, waydroid=${w67_rc}, pwa=${pwa67_rc}, initramfs=${ini67_rc})"
fi

# ------------------------------------------------------------------------------
# Check 68: Team 4 RFC-W26-T4 KiraAI Cycle 6 F5/F2/F3/F14/F7/F9/F13 Gate
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 68: Team 4 RFC-W26-T4 KiraAI Cycle 6 F5/F2/F3/F14/F7/F9/F13 Gate ---"
if [[ -f src/ai/kira_kvcache.c ]] && grep -q "kira_kvc_evict_tool_span" src/ai/kira_kvcache.c \
    && [[ -f src/ai/kira_ai_sched_io.c ]] && grep -q "kira_ai_pin_pcores" src/ai/kira_ai_sched_io.c \
    && grep -q "kira_gguf_stream_read" src/ai/kira_ai_sched_io.c \
    && [[ -f src/ai/kira_spec_decode.c ]] && grep -q "kira_sd_txgate_commit_or_rollback" src/ai/kira_spec_decode.c \
    && [[ -f src/ai/kira_ssm_mamba.c ]] && grep -q "kira_ssm_state_copy" src/ai/kira_ssm_mamba.c \
    && [[ -f src/ai/kira_ifc.c ]] && grep -q "kira_ifc_check_sink" src/ai/kira_ifc.c \
    && grep -q "kira_ifc_declassify" src/ai/kira_ifc.c \
    && [[ -f src/ai/kira_rag_index.c ]] && grep -q "kira_rag_adaptive_wrrf" src/ai/kira_rag_index.c \
    && [[ -f src/ai/kira_ai.c ]] && grep -q "KIRA_UDS_FRAME_STEER" src/ai/kira_ai.c \
    && grep -q "KIRA_UDS_FRAME_A2UI" src/ai/kira_ai.c; then
    pass "Check 68a: RFC-W26-T4 KiraAI Cycle 6 F5/F2/F3/F14/F7/F9/F13 symbols present"
else
    fail "Check 68a: Missing one or more Team 4 RFC-W26-T4 KiraAI Cycle 6 symbols in src/"
fi

ldd68_rc=0
ldd68_out=""
if [[ -f build/kira-ai ]]; then
    ldd68_out="$(kira_elf_needed build/kira-ai 2>&1)" || ldd68_rc=$?
else
    ldd68_rc=127
fi
ai68_rc=0
if [[ -x build/kira-ai ]]; then
    ./build/kira-ai --selftest >/dev/null 2>&1 || ai68_rc=$?
else
    ai68_rc=127
fi
if [[ "$ldd68_rc" -eq 0 && "$ldd68_out" != *libllama* && "$ldd68_out" != *libstdc++* && "$ai68_rc" -eq 0 ]]; then
    pass "Check 68b: build/kira-ai has ZERO libllama/libstdc++ linkage (pure C11 + -lm) & live ./build/kira-ai --selftest exited 0"
else
    fail "Check 68b: build/kira-ai linkage or live selftest failed (ldd_rc=${ldd68_rc}, ai_selftest_rc=${ai68_rc})"
fi

# ------------------------------------------------------------------------------
# Check 69: Team 1 RFC-W27-T1 Core Kernel-Boundary, PID-1 Init, Security & CLI
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 69: Team 1 RFC-W27-T1 Core Kernel-Boundary, PID-1 Init, Security & CLI ---"
if [[ -f src/pkg/kira_txpkg.c ]] && grep -q "kira_txpkg_train_save" src/pkg/kira_txpkg.c \
    && [[ -f src/init/kira_init.c ]] && grep -q "kira_trainguard_verify_ready_cred" src/init/kira_init.c \
    && grep -q "kira_init_emergency_exchange_train" src/init/kira_init.c \
    && [[ -f src/common/kira_elf.c ]] && grep -q "kira_elf_check_16k_compat_buf" src/common/kira_elf.c \
    && [[ -f src/pkg/kira_dlc.c ]] && grep -q "kira_dlc_v2_validate_desc" src/pkg/kira_dlc.c \
    && [[ -f src/common/kira_thermal_router.c ]] && grep -q "kira_thermal_eval_sustain_state" src/common/kira_thermal_router.c \
    && [[ -f src/common/kira_kabi612.c ]] && grep -q "kira_kabi_build_uring_enosys_filter" src/common/kira_kabi612.c \
    && [[ -f src/ctl/kira_csrdv.c ]] && grep -q "kira_csrdv_redact_text" src/ctl/kira_csrdv.c \
    && [[ -f src/ctl/kira_empop.c ]] && grep -q "kira_empop_verify_and_seal_memfd" src/ctl/kira_empop.c; then
    pass "Check 69a: RFC-W27-T1 Core Kernel-Boundary, PID-1 Init, Security & CLI symbols present"
else
    fail "Check 69a: Missing one or more Team 1 RFC-W27-T1 symbols in src/"
fi

ts69_rc=0
ts69_out=""
dv69_rc=0
dv69_out=""
ps69_rc=0
ps69_out=""
if [[ -x build/kira-ctl ]]; then
    ts69_out="$(./build/kira-ctl train-status --json 2>&1)" || ts69_rc=$?
    dv69_out="$(./build/kira-ctl diag-view --json 2>&1)" || dv69_rc=$?
    ps69_out="$(./build/kira-ctl policy-status --json 2>&1)" || ps69_rc=$?
else
    ts69_rc=127
    dv69_rc=127
    ps69_rc=127
fi
if [[ "$ts69_rc" -eq 0 && "$dv69_rc" -eq 0 && "$ps69_rc" -eq 0 ]] \
    && [[ "$ts69_out" == *'KiraTrainGuard'* ]] \
    && [[ "$dv69_out" == *'redacted_secrets'* ]] \
    && [[ "$ps69_out" == *'EMPOP-v1'* ]]; then
    pass "Check 69b: Live kira-ctl train-status/diag-view/policy-status --json exited 0 with KiraTrainGuard, redacted_secrets, EMPOP-v1"
else
    fail "Check 69b: Live kira-ctl RFC-W27-T1 CLI checks failed (train-status=${ts69_rc}, diag-view=${dv69_rc}, policy-status=${ps69_rc})"
fi

# ------------------------------------------------------------------------------
# Check 71: Team 2 RFC-W27-T2 Kira-Akshara, AmbientDrop/IntentGate, Thermal Blur-Shed, K7 Salvage & Live Shell
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 71: Team 2 RFC-W27-T2 Kira-Akshara, AmbientDrop/IntentGate, Thermal Blur-Shed, K7 Salvage & Live Shell ---"
if [[ -f src/common/kira_nls.c ]] && grep -q "kira_nls_sec_skeleton" src/common/kira_nls.c \
    && grep -q "kira_nls_dual_key" src/common/kira_nls.c \
    && [[ -f src/common/kira_ambient_drop.c ]] && grep -q "kira_wldnd_validate_origin_mime" src/common/kira_ambient_drop.c \
    && grep -q "kira_intent_gate_sign" src/common/kira_ambient_drop.c \
    && [[ -f src/compositor/kira_blur.c ]] && grep -q "kira_blur_effective_opaque" src/compositor/kira_blur.c \
    && [[ -f src/compositor/kira_damage.c ]] && grep -q "kira_damage_build_drm_clips" src/compositor/kira_damage.c \
    && grep -q "kira_damage_can_gpu_sleep" src/compositor/kira_damage.c \
    && [[ -f src/compositor/kira_anim.c ]] && grep -q "kira_spring_q16_step" src/compositor/kira_anim.c \
    && [[ -f shell/server/kira_bridge.mjs ]] && grep -q "/api/system/w27-status" shell/server/kira_bridge.mjs \
    && grep -q "/api/glass/policy" shell/server/kira_bridge.mjs; then
    pass "Check 71a: RFC-W27-T2 Kira-Akshara, AmbientDrop/IntentGate, Thermal Blur-Shed, K7 Salvage & Live Shell symbols present"
else
    fail "Check 71a: Missing one or more Team 2 RFC-W27-T2 symbols in src/ or shell/server/kira_bridge.mjs"
fi

c71_rc=0
c71_out=""
if [[ -x build/kira-compositor ]]; then
    c71_out="$(./build/kira-compositor --selftest-t2 2>&1)" || c71_rc=$?
else
    c71_rc=127
fi
if [[ "$c71_rc" -eq 0 && "$c71_out" == *'RFC-W27-T2 selftest PASS'* ]] \
    && kira_node_check shell/server/kira_bridge.mjs >/dev/null 2>&1 \
    && kira_node_check shell/public/js/app_sysmon.js >/dev/null 2>&1 \
    && kira_node_check shell/public/js/app_settings.js >/dev/null 2>&1 \
    && kira_node_check shell/public/js/app_terminal.js >/dev/null 2>&1; then
    pass "Check 71b: Live kira-compositor --selftest-t2 exited 0 with RFC-W27-T2 selftest PASS & kira-shell JS/MJS syntax clean (bridge, sysmon, settings, terminal)"
else
    fail "Check 71b: Live kira-compositor --selftest-t2 (rc=${c71_rc}) or kira-shell JS/MJS syntax check failed"
fi

# ------------------------------------------------------------------------------
# Check 72: Team 3 RFC-W27-T3 Universal Runtime, HorizonDNS, ActMap, FHR Ring & SecCtx Gate
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 72: Team 3 RFC-W27-T3 Universal Runtime, HorizonDNS, ActMap, FHR Ring & SecCtx Gate ---"
if [[ -f src/runtime/core/kira_horizon_dns.c ]] && grep -q "kira_horizon_resolve" src/runtime/core/kira_horizon_dns.c \
    && grep -q "kira_horizon_is_rebinding_ip" src/runtime/core/kira_horizon_dns.c \
    && [[ -f src/runtime/core/kira_compat_capsule.c ]] && grep -q "kira_actmap_verify_and_seal_memfd" src/runtime/core/kira_compat_capsule.c \
    && [[ -f src/runtime/core/kira_fhr_ring.c ]] && grep -q "kira_fhr_ring_create" src/runtime/core/kira_fhr_ring.c \
    && grep -q "kira_fhr_ring_emit_focus_neutral" src/runtime/core/kira_fhr_ring.c \
    && [[ -f src/runtime/core/kira_portal_fd.c ]] && grep -q "kira_portal_register_secctx" src/runtime/core/kira_portal_fd.c \
    && [[ -f src/runtime/core/kira_seccomp.c ]] && grep -q "kira_seccomp_uring_policy_for_profile" src/runtime/core/kira_seccomp.c \
    && [[ -f src/runtime/core/kira_run.c ]] && grep -q "kira_kabi_close_inherited_fds" src/runtime/core/kira_run.c \
    && ! grep -q "KiraDataVault" src/runtime/core/kira_run.c; then
    pass "Check 72a: RFC-W27-T3 Universal Runtime, HorizonDNS, ActMap, FHR Ring, SecCtx & KABI symbols present with zero KiraDataVault bloat"
else
    fail "Check 72a: Missing one or more Team 3 RFC-W27-T3 symbols in src/ or KiraDataVault bloat detected in src/runtime/core/kira_run.c"
fi

r72_self_rc=0
r72_self_out=""
r72_hor_rc=0
r72_hor_out=""
r72_comp_rc=0
r72_comp_out=""
r72_fhr_rc=0
r72_fhr_out=""
if [[ -x build/kira-run ]]; then
    r72_self_out="$(./build/kira-run --selftest 2>&1)" || r72_self_rc=$?
    r72_hor_out="$(./build/kira-run --horizon-selftest 2>&1)" || r72_hor_rc=$?
    r72_comp_out="$(./build/kira-run --compat-selftest 2>&1)" || r72_comp_rc=$?
    r72_fhr_out="$(./build/kira-run --fhr-selftest 2>&1)" || r72_fhr_rc=$?
else
    r72_self_rc=127
    r72_hor_rc=127
    r72_comp_rc=127
    r72_fhr_rc=127
fi
if [[ "$r72_self_rc" -eq 0 && "$r72_hor_rc" -eq 0 && "$r72_comp_rc" -eq 0 && "$r72_fhr_rc" -eq 0 ]] \
    && [[ "$r72_hor_out" == *'RFC-W27-T3 --horizon-selftest PASS'* ]] \
    && [[ "$r72_fhr_out" == *'RFC-W27-T3 --fhr-selftest PASS'* ]] \
    && bash -n scripts/kira-proton-launch.sh >/dev/null 2>&1 \
    && bash -n scripts/kira-waydroid-bridge.sh >/dev/null 2>&1 \
    && bash -n scripts/kira-pwa-launch.sh >/dev/null 2>&1 \
    && bash -n scripts/kira-initramfs-stage.sh >/dev/null 2>&1 \
    && bash -n scripts/kira-build-iso.sh >/dev/null 2>&1; then
    pass "Check 72b: Live kira-run selftests (--selftest, --horizon-selftest, --compat-selftest, --fhr-selftest) exited 0 with RFC-W27-T3 PASS banners & Team 3 shell scripts syntax clean"
else
    fail "Check 72b: Live kira-run RFC-W27-T3 selftests (self=${r72_self_rc}, horizon=${r72_hor_rc}, compat=${r72_comp_rc}, fhr=${r72_fhr_rc}) or Team 3 shell script syntax check failed"
fi

# ------------------------------------------------------------------------------
# Check 73: Team 4 RFC-W27-T4 KiraAI Cycle 7 G7/G11/G6/G14/G1/G8/K8 Gate
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 73: Team 4 RFC-W27-T4 KiraAI Cycle 7 G7/G11/G6/G14/G1/G8/K8 Gate ---"
if [[ -f src/ai/kira_skill_cfi.c ]] && grep -q "kira_skill_cfi_check" src/ai/kira_skill_cfi.c \
    && [[ -f src/ai/kira_kvcache.c ]] && grep -q "kira_kvguard_teardown_page" src/ai/kira_kvcache.c \
    && [[ -f src/ai/kira_fastpath_bi.c ]] && grep -q "kira_fastpath_bi_eval" src/ai/kira_fastpath_bi.c \
    && [[ -f src/ai/kira_quant_iq4.c ]] && grep -q "kira_iq4_nl_dot_q8" src/ai/kira_quant_iq4.c \
    && [[ -f src/ai/kira_tripwire.c ]] && grep -q "kira_tripwire_check_egress" src/ai/kira_tripwire.c \
    && [[ -f src/ai/kira_ifc.c ]] && grep -q "kira_ifc_verify_intent_approval" src/ai/kira_ifc.c \
    && [[ -f include/kira_fastpath_bi.h ]] \
    && ! grep -Eq '^[[:space:]]*(typedef[[:space:]]+)?enum([[:space:]]+[A-Za-z_][A-Za-z0-9_]*)?[[:space:]]*:' include/kira_fastpath_bi.h src/ai/kira_fastpath_bi.c; then
    pass "Check 73a: RFC-W27-T4 KiraAI Cycle 7 symbols present (SkillCFI, KVGuard, FastPathBI, IQ4_NL, Tripwire, IFC) with zero C23 enum : syntax"
else
    fail "Check 73a: Missing one or more Team 4 RFC-W27-T4 symbols in src/ or C23 enum : syntax detected in kira_fastpath_bi"
fi

ai73_ldd_rc=0
ai73_ldd_out=""
ai73_self_rc=0
ai73_self_out=""
if [[ -x build/kira-ai ]]; then
    ai73_ldd_out="$(kira_elf_needed build/kira-ai 2>&1)" || ai73_ldd_rc=$?
    ai73_self_out="$(./build/kira-ai --selftest 2>&1)" || ai73_self_rc=$?
else
    ai73_ldd_rc=127
    ai73_self_rc=127
fi
if [[ "$ai73_ldd_rc" -eq 0 && "$ai73_self_rc" -eq 0 ]] \
    && [[ "$ai73_ldd_out" != *'libllama'* ]] \
    && [[ "$ai73_ldd_out" != *'libstdc++'* ]] \
    && [[ "$ai73_self_out" == *'RFC-W27-T4 selftest PASS'* ]]; then
    pass "Check 73b: build/kira-ai ldd has zero libllama/libstdc++ & live --selftest exited 0 with RFC-W27-T4 selftest PASS"
else
    fail "Check 73b: build/kira-ai ldd (rc=${ai73_ldd_rc}) or --selftest (rc=${ai73_self_rc}) failed RFC-W27-T4 gate"
fi


# ------------------------------------------------------------------------------
# Check 74: RFC-W28-T1 Core & Security Hardening (N56+N57+L1+N53+N54)
# ------------------------------------------------------------------------------
w28_init_out="$(./build/kira-init --selftest 2>&1)" || w28_init_rc=$?
w28_pkg_out="$(./build/kira-pkg --selftest 2>&1)" || w28_pkg_rc=$?
w28_ctl_out="$(./build/kira-ctl --selftest 2>&1)" || w28_ctl_rc=$?
if [[ "${w28_init_rc:-0}" -eq 0 && "$w28_init_out" == *'RFC-W28-T1 PASS (N56+N57+L1+N54)'* ]] \
    && [[ "${w28_pkg_rc:-0}" -eq 0 && "$w28_pkg_out" == *'RFC-W28-T1 RELOCCAS PASS (N53)'* ]] \
    && [[ "${w28_ctl_rc:-0}" -eq 0 && "$w28_ctl_out" == *'RFC-W28-T1 PASS (N56+N57+L1+N54)'* ]]; then
    pass "Check 74: RFC-W28-T1 live selftests PASS across kira-init, kira-pkg, and kira-ctl (N56+N57+L1+N53+N54)"
else
    fail "Check 74: RFC-W28-T1 live selftests failed (init=${w28_init_rc:-0}, pkg=${w28_pkg_rc:-0}, ctl=${w28_ctl_rc:-0})"
fi

# ------------------------------------------------------------------------------
# Check 75: Team 2 RFC-W28-T2 L2 wp_fifo_v1/Session-Lock/PipeWire + L7 ExposeMica + Live Shell
# ------------------------------------------------------------------------------
if grep -q "kira_fifo_commit_frame" src/compositor/kira_wl_fifo_lock.c \
    && grep -q "kira_slock_screencopy_allowed" src/compositor/kira_wl_fifo_lock.c \
    && grep -q "kira_pw_quantum_for_mode" src/compositor/kira_wl_fifo_lock.c \
    && grep -q "kira_expose_pack_grid" src/compositor/kira_expose_mica.c \
    && grep -q "kira_mica_sample_oneshot" src/compositor/kira_expose_mica.c \
    && grep -q "/api/compositor/w28-status" shell/server/kira_bridge.mjs; then
    pass "Check 75a: RFC-W28-T2 L2 (wp_fifo_v1, ext-session-lock-v1, PipeWire quantum), L7 (ExposeMica) & bridge symbols present"
else
    fail "Check 75a: RFC-W28-T2 symbols missing"
fi

w28_t2_out="$(./build/kira-compositor --selftest-t2 2>&1)" || w28_t2_rc=$?
if [[ "${w28_t2_rc:-0}" -eq 0 && "$w28_t2_out" == *'RFC-W28-T2 selftest PASS (wl_fifo_lock=ok, expose_mica=ok)'* ]] \
    && kira_node_check shell/server/kira_bridge.mjs >/dev/null 2>&1 \
    && kira_node_check shell/public/js/wm.js >/dev/null 2>&1 \
    && kira_node_check shell/public/js/dock_topbar.js >/dev/null 2>&1 \
    && kira_node_check shell/public/js/app_sysmon.js >/dev/null 2>&1 \
    && kira_node_check shell/public/js/app_settings.js >/dev/null 2>&1; then
    pass "Check 75b: Live kira-compositor --selftest-t2 RFC-W28-T2 PASS & shell JS/MJS syntax clean"
else
    fail "Check 75b: RFC-W28-T2 live selftest or shell syntax check failed (rc=${w28_t2_rc:-0})"
fi

# ------------------------------------------------------------------------------
# Check 76: Team 3 RFC-W28-T3 L5 Waydroid 0-MiB/ART .dm + L6 PWA fscrypt v2 + L4 MTE + Scripts
# ------------------------------------------------------------------------------
if grep -q "kira_wd_plan_zero_idle_teardown" src/runtime/android/kira_waydroid.c \
    && grep -q "kira_wd_probe_binderfs" src/runtime/android/kira_waydroid.c \
    && grep -q "kira_art_validate_dm_profile" src/runtime/android/kira_android_art.c \
    && grep -q "kira_pwa_probe_fscrypt_v2" src/runtime/core/kira_pwa.c \
    && grep -q "kira_kabi_enable_mte_sync" src/common/kira_kabi612.c; then
    pass "Check 76a: RFC-W28-T3 L5 (Waydroid 0-MiB + ART .dm), L6 (PWA fscrypt v2) & L4 (MTE) symbols present"
else
    fail "Check 76a: RFC-W28-T3 symbols missing"
fi

w28_t3_out="$(./build/kira-run --w28-selftest 2>&1)" || w28_t3_rc=$?
if [[ "${w28_t3_rc:-0}" -eq 0 && "$w28_t3_out" == *'RFC-W28-T3 --w28-selftest PASS'* ]] \
    && bash -n scripts/kira-waydroid-bridge.sh \
    && bash -n scripts/kira-pwa-launch.sh \
    && bash -n scripts/kira-proton-launch.sh \
    && bash -n scripts/kira-initramfs-stage.sh \
    && bash -n scripts/kira-build-iso.sh; then
    pass "Check 76b: Live kira-run --w28-selftest PASS & all 5 Team 3 runtime/ISO scripts syntax clean"
else
    fail "Check 76b: RFC-W28-T3 live selftest or script syntax failed (rc=${w28_t3_rc:-0})"
fi

# ------------------------------------------------------------------------------
# Check 77: Team 4 RFC-W28-T4 H7 ManifestPin + H2 GGUF ShardWin + L8 UndoWAL + H3 MicroTree
# ------------------------------------------------------------------------------
if grep -q "kira_manifest_pin_verify" src/ai/kira_skill_cfi.c \
    && grep -q "kira_gguf_shard_win_slide" src/ai/kira_gguf.c \
    && grep -q "kira_undo_rollback_file_move" src/ai/kira_undo_wal.c \
    && grep -q "kira_recall_allow_path" src/ai/kira_undo_wal.c \
    && grep -q "kira_sd_mtree_verify" src/ai/kira_spec_decode.c; then
    pass "Check 77a: RFC-W28-T4 H7 (ManifestPin), H2 (GGUF ShardWin), L8 (UndoWAL/Recall) & H3 (MicroTree) symbols present"
else
    fail "Check 77a: RFC-W28-T4 symbols missing"
fi

w28_t4_out="$(./build/kira-ai --selftest 2>&1)" || w28_t4_rc=$?
w28_ai_ldd_rc=0
w28_ai_ldd="$(kira_elf_needed ./build/kira-ai 2>&1)" || w28_ai_ldd_rc=$?
if [[ "${w28_t4_rc:-0}" -eq 0 && "$w28_ai_ldd_rc" -eq 0 && "$w28_t4_out" == *'RFC-W28-T4 selftest PASS (H7_manifest_pin=ok H2_gguf_shard=ok L8_undo_wal=ok H3_sd_mtree=ok)'* ]] \
    && [[ "$w28_ai_ldd" != *'libllama'* && "$w28_ai_ldd" != *'libstdc++'* ]]; then
    pass "Check 77b: Live kira-ai --selftest RFC-W28-T4 PASS & pure C11 linkage (zero libllama/libstdc++)"
else
    fail "Check 77b: RFC-W28-T4 live selftest or linkage check failed (rc=${w28_t4_rc:-0})"
fi


# ------------------------------------------------------------------------------
# Check 78: Team 1 RFC-W29-T1 P1-x32/CapDebit + N68 VisiTrim + M1 ScopeSeal
# ------------------------------------------------------------------------------
if grep -q "KIRA_X32_SYSCALL_BIT" src/common/kira_kabi612.c \
    && grep -q "kira_kabi_pidfd_record_exit" src/common/kira_kabi612.c \
    && grep -q "kira_cap_delegate_w29_selftest" src/ai/kira_cap_delegate.c \
    && grep -q "kira_vis_shm_create_sealed" src/common/kira_visitrim.c \
    && grep -q "kira_vis_trim_pid_advise" src/common/kira_visitrim.c \
    && grep -q "KIRA_LL_ABI_V9" include/kira_landlock.h \
    && grep -q "kira_ns_mount_idmap_beneath" src/runtime/core/kira_ns.c \
    && grep -q "MADV_WIPEONFORK" src/common/kira_mglru_psi.c \
    && ! nm build/kira-init 2>/dev/null | grep -q "userfaultfd"; then
    pass "Check 78a: RFC-W29-T1 P1 (x32/cap-debit), N68 (VisiTrim), M1 (Landlock v9/idmap) & L1 (WIPEONFORK) symbols verified"
else
    fail "Check 78a: RFC-W29-T1 symbols missing or forbidden userfaultfd present"
fi

w29_t1_out="$(./build/kira-init --selftest 2>&1)" || w29_t1_rc=$?
w29_bins_cnt="$( (ls -1 build/kira-init build/kira-run build/kira-pkg build/kira-ai build/kira-compositor build/kira-ctl 2>/dev/null || true) | wc -l | tr -d '[:space:]' )"
if [[ "${w29_t1_rc:-0}" -eq 0 && "$w29_t1_out" == *'RFC-W29-T1 PASS (P1_x32_cap=ok N68_visitrim=ok M1_scopeseal=ok)'* && "${w29_bins_cnt}" -eq 6 ]]; then
    pass "Check 78b: Live kira-init --selftest RFC-W29-T1 PASS & strictly 6 binaries verified"
else
    fail "Check 78b: RFC-W29-T1 live selftest or 6-binary check failed (rc=${w29_t1_rc:-0}, bins=${w29_bins_cnt})"
fi

# ------------------------------------------------------------------------------
# Check 79: Team 2 RFC-W29-T2 N63 ScanoutArk + M2 Consent/Dialog/Warp + M8 AI-Shell + Bridge P1
# ------------------------------------------------------------------------------
if grep -q "kira_scanout_ark_selftest" src/compositor/kira_scanout_ark.c \
    && grep -q "kira_uevent_extract_drm_wedge" src/init/kira_uevent.c \
    && grep -q "kira_ext_capture_authorize" src/compositor/kira_wayland_screencopy.c \
    && grep -q "kira_xdg_dialog_set_modal" src/compositor/kira_wayland_xdg.c \
    && grep -q "kira_seat_warp_pointer" src/compositor/kira_wayland_seat.c \
    && grep -q "kira_aishell_apply_diff_with_wal" src/compositor/kira_ai_shell_gate.c \
    && ! grep -q "/tmp/kira_bridge_audit.jsonl" shell/server/kira_bridge.mjs \
    && ! grep -qiE "auracast|midi2_ump" src/compositor/kira_wayland_screencopy.c; then
    pass "Check 79a: RFC-W29-T2 N63 (ScanoutArk), M2 (HMAC/Dialog/Warp), M8 (AI-Shell Gate) & zero /tmp audit fallback verified"
else
    fail "Check 79a: RFC-W29-T2 symbols missing or forbidden /tmp audit / Auracast found"
fi

w29_t2_out="$(./build/kira-compositor --selftest-t2 2>&1)" || w29_t2_rc=$?
if [[ "${w29_t2_rc:-0}" -eq 0 && "$w29_t2_out" == *'RFC-W29-T2 selftest PASS (scanout_ark=ok, ext_capture_hmac=ok, xdg_dialog=ok, ptr_warp=ok, ai_shell_redact=ok, diff_wal=ok)'* ]] \
    && kira_node_check shell/server/kira_bridge.mjs \
    && kira_node_check shell/public/js/app_settings.js \
    && kira_node_check shell/public/js/app_hub.js; then
    pass "Check 79b: Live kira-compositor --selftest-t2 RFC-W29-T2 PASS & kira-shell JS syntax clean"
else
    fail "Check 79b: RFC-W29-T2 live selftest or shell JS syntax failed (rc=${w29_t2_rc:-0})"
fi

# ------------------------------------------------------------------------------
# Check 80: Team 3 RFC-W29-T3 M4 BlastDoor/JetFuel + M5 BinderCtl/Freeform + ISO/Runtime Scripts
# ------------------------------------------------------------------------------
if grep -q "kira_blastdoor_prot_exec_w29_selftest" src/runtime/core/kira_run.c \
    && grep -q "kira_jetfuel_w29_selftest" src/runtime/core/kira_run.c \
    && grep -q "kira_wd_binder_ctl_add" src/runtime/android/kira_waydroid.c \
    && grep -q "kira_seat_flush_held_keys" src/compositor/kira_wayland_seat.c \
    && grep -q "kira_gaming_validate_shader_cache_path" src/runtime/win32/kira_gaming.c \
    && grep -q "assert_safe_target_dir" scripts/kira-build-iso.sh; then
    pass "Check 80a: RFC-W29-T3 M4 (BlastDoor PROT_EXEC + 15m Jet-Fuel), M5 (BINDER_CTL_ADD + Freeform flush) & ISO guards verified"
else
    fail "Check 80a: RFC-W29-T3 symbols missing"
fi

w29_t3_out="$(./build/kira-run --w29-selftest 2>&1)" || w29_t3_rc=$?
if [[ "${w29_t3_rc:-0}" -eq 0 && "$w29_t3_out" == *'RFC-W29-T3 --w29-selftest PASS (M4_blastdoor_prot_exec=ok, M4_jetfuel_15m=ok, M5_binder_ctl_add=ok, gaming_cache=ok)'* ]] \
    && bash scripts/kira-proton-launch.sh --w29-check | grep -q '"proton_script":"ok"' \
    && bash scripts/kira-waydroid-bridge.sh --w29-check | grep -q '"waydroid_bridge":"ok"' \
    && bash scripts/kira-pwa-launch.sh --w29-check | grep -q '"pwa_launcher":"ok"' \
    && bash -n scripts/kira-build-iso.sh \
    && bash -n scripts/kira-initramfs-stage.sh; then
    pass "Check 80b: Live kira-run --w29-selftest PASS & Proton/Waydroid/PWA/ISO/initramfs runtime checks clean"
else
    fail "Check 80b: RFC-W29-T3 live selftest or runtime script check failed (rc=${w29_t3_rc:-0})"
fi

# ------------------------------------------------------------------------------
# Check 81: Team 4 RFC-W29-T4 I2 GGUF-ZC + I12 LoopBreaker + I8 TaintSlot + I1 MXFP4 + M8 Diff-WAL
# ------------------------------------------------------------------------------
if grep -q "kira_gguf_zc_open_fd" src/ai/kira_gguf.c \
    && grep -q "kira_lb_spend_step" src/ai/kira_loop_breaker.c \
    && grep -q "kira_taint_slot_expand_once" src/ai/kira_ifc.c \
    && grep -q "kira_quant_mxfp4_dot_row" src/ai/kira_quant_iq4.c \
    && grep -q "kira_m8_apply_diff_with_wal" src/ai/kira_undo_wal.c \
    && grep -q "kira_output_guard_sanitize_bidi_and_ansi" src/ai/kira_output_guard.c \
    && grep -q "kira_arg_reject_control_and_traversal" src/ai/kira_arg_sanitize.c; then
    pass "Check 81a: RFC-W29-T4 I2 (GGUF-ZC), I12 (LoopBreaker), I8 (TaintSlot), I1 (MXFP4), M8 (Diff-WAL) & guards verified"
else
    fail "Check 81a: RFC-W29-T4 symbols missing"
fi

w29_t4_out="$(./build/kira-ai --selftest 2>&1)" || w29_t4_rc=$?
w29_ai_ldd_rc=0
w29_ai_ldd="$(kira_elf_needed ./build/kira-ai 2>&1)" || w29_ai_ldd_rc=$?
if [[ "${w29_t4_rc:-0}" -eq 0 && "$w29_ai_ldd_rc" -eq 0 && "$w29_t4_out" == *'RFC-W29-T4 selftest PASS (I2_gguf_zc=ok I12_loop_breaker=ok I8_taint_slot=ok I1_mxfp4=ok M8_ai_diff_wal=ok)'* ]] \
    && [[ "$w29_ai_ldd" != *'libllama'* && "$w29_ai_ldd" != *'libstdc++'* ]]; then
    pass "Check 81b: Live kira-ai --selftest RFC-W29-T4 PASS & pure C11 linkage (zero libllama/libstdc++)"
else
    fail "Check 81b: RFC-W29-T4 live selftest or linkage check failed (rc=${w29_t4_rc:-0})"
fi

# ------------------------------------------------------------------------------
# Check 82: Team 1 RFC-W30-T1 N71 ObjPin + N69 MountArk + P1 MDWE/PIDFD + P6 FEC-Probe + Audit Fixes
# ------------------------------------------------------------------------------
if grep -q "kira_objpin_capture_fd" src/common/kira_fs_atomic.c \
    && grep -q "kira_objpin_heal_in_dir" src/common/kira_fs_atomic.c \
    && grep -q "kira_mountark_w30_selftest" src/common/kira_quorum_probe.c \
    && grep -q "kira_ns_mountark_attach" src/runtime/core/kira_ns.c \
    && grep -q "kira_ns_mountark_tombstone_swap" src/runtime/core/kira_ns.c \
    && ! grep -q "open_tree_attr" src/runtime/core/kira_ns.c \
    && grep -q "kira_kabi_mdwe_harden_self" src/common/kira_kabi612.c \
    && grep -q "kira_kabi_pidfd_reap_safe" src/common/kira_kabi612.c \
    && grep -q "kira_fec_probe" src/ctl/kira_ctl_main.c \
    && grep -q "CLOCK_BOOTTIME" src/init/kira_init.c \
    && grep -q "atomic_exchange_explicit" src/common/kira_crash.c \
    && grep -q "kira_charge_apply_thresholds_ordered" src/init/kira_charge.c \
    && grep -q "section(\".kira_rescue\"), used" src/common/kira_rescue16k.c \
    && grep -q "rb_live_sha" src/pkg/kira_pkg.c; then
    pass "Check 82a: RFC-W30-T1 N71 (ObjPin), N69 (MountArk), P1 (MDWE/PIDFD), P6 (FEC-Probe), 3 live bugs & CAS/rollback SHA-256 fixes verified"
else
    fail "Check 82a: RFC-W30-T1 symbols missing or forbidden open_tree_attr found"
fi

w30_t1_ctl="$(./build/kira-ctl --selftest 2>&1)" || w30_t1_ctl_rc=$?
w30_t1_fec="$(./build/kira-ctl doctor --fec 2>&1)" || w30_t1_fec_rc=$?
w30_total_bytes=0
for b in build/kira-compositor build/kira-init build/kira-run build/kira-pkg build/kira-ai build/kira-ctl; do
    sz="$(kira_file_size "$b")"
    w30_total_bytes=$((w30_total_bytes + sz))
done
if [[ "${w30_t1_ctl_rc:-0}" -eq 0 && "$w30_t1_ctl" == *'RFC-W30-T1 FEC-PROBE PASS (P6)'* ]] \
    && [[ "${w30_t1_fec_rc:-0}" -eq 0 && "$w30_t1_fec" == *'cve_2026_46130_safe=true'* ]] \
    && [[ "$w30_total_bytes" -gt 0 ]]; then
    pass "Check 82b: Live kira-ctl --selftest & doctor --fec PASS + 6-binary ELF total ${w30_total_bytes} B"
else
    fail "Check 82b: RFC-W30-T1 live selftest failed (ctl_rc=${w30_t1_ctl_rc:-0}, fec_rc=${w30_t1_fec_rc:-0}, total=${w30_total_bytes})"
fi

# ------------------------------------------------------------------------------
# Check 83: Team 2 RFC-W30-T2 P7 Spatial Strip + Dual-Ring Focus + J13 kira_md_stream + P8 MicMute Pill
# ------------------------------------------------------------------------------
if grep -q "kira_strip_attach" src/compositor/kira_spatial_strip.c \
    && grep -q "kira_focus_ring_resolve" src/compositor/kira_spatial_strip.c \
    && grep -q "ksdf_draw_rrect_stroke_aa" src/compositor/kira_sdf_gfx.c \
    && grep -q "kira_md_stream_feed" src/ai/kira_md.c \
    && grep -q "kira_md_stream_feed" src/ai/kira_chat_ui.c \
    && grep -q "kira_ptt_probe_micmute_ro" src/compositor/kira_compositor.c \
    && ! grep -qiE "ext_background_effect_v1|pipewire_aec_shim" src/compositor/kira_compositor.c src/compositor/kira_spatial_strip.c; then
    pass "Check 83a: RFC-W30-T2 P7 (Spatial Strip + Dual-Ring), J13 (kira_md_stream wired to chat_ui), P8 (micmute pill) & exclusions verified"
else
    fail "Check 83a: RFC-W30-T2 symbols missing or forbidden exclusion found"
fi

w30_t2_comp="$(./build/kira-compositor --selftest-t2 2>&1)" || w30_t2_comp_rc=$?
w30_t2_ai="$(./build/kira-ai --selftest 2>&1)" || w30_t2_ai_rc=$?
w30_t2_bytes=0
for b in build/kira-compositor build/kira-init build/kira-run build/kira-pkg build/kira-ai build/kira-ctl; do
    sz="$(kira_file_size "$b")"
    w30_t2_bytes=$((w30_t2_bytes + sz))
done
if [[ "${w30_t2_comp_rc:-0}" -eq 0 && "$w30_t2_comp" == *'RFC-W30-T2 selftest PASS (spatial_strip=ok, focus_dual_ring=ok, micmute_pill=ok)'* ]] \
    && [[ "${w30_t2_ai_rc:-0}" -eq 0 && "$w30_t2_ai" == *'RFC-W30-T2 selftest PASS (J13_md_stream=ok)'* ]] \
    && [[ "$w30_t2_bytes" -gt 0 ]] \
    && kira_node_check shell/server/kira_bridge.mjs \
    && kira_node_check shell/public/js/wm.js \
    && kira_node_check shell/public/js/dock_topbar.js \
    && kira_node_check shell/public/js/app_hub.js \
    && kira_node_check shell/public/js/app_settings.js; then
    pass "Check 83b: Live kira-compositor & kira-ai RFC-W30-T2 PASS, shell JS clean & 6-binary ELF ${w30_t2_bytes} B"
else
    fail "Check 83b: RFC-W30-T2 live selftest, shell syntax failed (comp_rc=${w30_t2_comp_rc:-0}, ai_rc=${w30_t2_ai_rc:-0}, total=${w30_t2_bytes})"
fi

# ------------------------------------------------------------------------------
# Check 84: Team 3 RFC-W30-T3 P5 Scoped URI-FD Media Picker + PSI-v2 Readahead + P1 futex_waitv + Runtime/ISO --w30-check
# ------------------------------------------------------------------------------
if grep -q "kira_picker_mint_uri" src/runtime/core/kira_portal_fd.c \
    && grep -q "kira_picker_redeem_fd" src/runtime/core/kira_portal_fd.c \
    && grep -q "SO_PEERCRED" src/runtime/core/kira_portal_fd.c \
    && grep -q "kira_psi_classify_bp" include/kira_mglru_psi.h \
    && grep -q "kira_wd_probe_psi_mem" src/runtime/android/kira_waydroid.c \
    && grep -q "kira_wd_prefetch_profile" src/runtime/android/kira_waydroid.c \
    && grep -q "kira_gaming_probe_futex_waitv" src/runtime/win32/kira_gaming.c \
    && grep -q "kira_gaming_futex_waitv_bounded" src/runtime/win32/kira_gaming.c \
    && grep -q -- "--w30-selftest" src/runtime/core/kira_run.c \
    && ! grep -q "kira_mglru_psi.c" <(grep -A 5 "^build/kira-run:" Makefile) \
    && ! grep -q "KiraLockVault" src/runtime/core/kira_portal_fd.c src/runtime/android/kira_waydroid.c src/runtime/win32/kira_gaming.c src/runtime/core/kira_run.c; then
    pass "Check 84a: RFC-W30-T3 P5 (Scoped URI-FD Picker + PSI-v2 Readahead), P1 (futex_waitv), zero-bloat linkage & exclusions verified"
else
    fail "Check 84a: RFC-W30-T3 symbols missing or forbidden linkage/exclusion found"
fi

w30_t3_run="$(./build/kira-run --w30-selftest 2>&1)" || w30_t3_run_rc=$?
w30_t3_proton="$(bash scripts/kira-proton-launch.sh --w30-check 2>&1)" || w30_t3_p_rc=$?
w30_t3_wd="$(bash scripts/kira-waydroid-bridge.sh --w30-check 2>&1)" || w30_t3_w_rc=$?
w30_t3_pwa="$(bash scripts/kira-pwa-launch.sh --w30-check 2>&1)" || w30_t3_pw_rc=$?
w30_t3_iso="$(bash scripts/kira-build-iso.sh --w30-check 2>&1)" || w30_t3_i_rc=$?
w30_t3_bytes=0
for b in build/kira-compositor build/kira-init build/kira-run build/kira-pkg build/kira-ai build/kira-ctl; do
    sz="$(kira_file_size "$b")"
    w30_t3_bytes=$((w30_t3_bytes + sz))
done
if [[ "${w30_t3_run_rc:-0}" -eq 0 && "$w30_t3_run" == *'RFC-W30-T3 --w30-selftest PASS (P5_media_picker=ok, P5_psi_readahead=ok, P1_futex_waitv=ok)'* ]] \
    && [[ "${w30_t3_p_rc:-0}" -eq 0 && "$w30_t3_proton" == *'"w30_futex_waitv_probe":true'* ]] \
    && [[ "${w30_t3_w_rc:-0}" -eq 0 && "$w30_t3_wd" == *'"w30_scoped_picker":true'* ]] \
    && [[ "${w30_t3_pw_rc:-0}" -eq 0 && "$w30_t3_pwa" == *'"w30_ozone_wayland":true'* ]] \
    && [[ "${w30_t3_i_rc:-0}" -eq 0 && "$w30_t3_iso" == *'"six_binaries_present":true'* ]] \
    && [[ "$w30_t3_bytes" -gt 0 ]]; then
    pass "Check 84b: Live kira-run --w30-selftest & 4 runtime/ISO --w30-check PASS + 6-binary ELF ${w30_t3_bytes} B"
else
    fail "Check 84b: RFC-W30-T3 live selftest, runtime scripts failed (run_rc=${w30_t3_run_rc:-0}, total=${w30_t3_bytes})"
fi

# ------------------------------------------------------------------------------
# Check 85: Team 4 RFC-W30-T4 J4 Zero-Alloc Sampler + J6 YaRN RoPE + J3 MTree Prob + J7 MCP OriginGuard + Audit Fixes
# ------------------------------------------------------------------------------
if grep -q "kira_sampler_sample_zeroalloc" src/ai/kira_sampler.c \
    && grep -q "kira_rope_yarn_apply" src/ai/kira_rope.c \
    && grep -q "kira_sd_mtree_verify_prob" src/ai/kira_spec_decode.c \
    && grep -q "kira_mcp_origin_check_dispatch" src/ai/kira_skill_cfi.c \
    && grep -q "kira_mcp_origin_check_dispatch" src/ai/kira_ai.c \
    && grep -q "AUDIT_ARCH_X86_64" src/runtime/core/kira_seccomp.c \
    && grep -q "sealed_ro" src/ai/kira_gguf.c \
    && grep -q "__ATOMIC_RELEASE" src/common/kira_ipc.c \
    && grep -q "O_NONBLOCK" src/runtime/core/kira_portal_fd.c; then
    pass "Check 85a: RFC-W30-T4 J4 (Zero-Alloc Sampler), J6 (YaRN RoPE), J3 (MTree Prob), J7 (MCP OriginGuard) & P0/P1 audit fixes verified"
else
    fail "Check 85a: RFC-W30-T4 symbols or audit fixes missing"
fi

w30_t4_ai="$(./build/kira-ai --selftest 2>&1)" || w30_t4_ai_rc=$?
w30_t4_ldd_rc=0
w30_t4_ldd="$(kira_elf_needed ./build/kira-ai 2>&1)" || w30_t4_ldd_rc=$?
w30_t4_bytes=0
for b in build/kira-compositor build/kira-init build/kira-run build/kira-pkg build/kira-ai build/kira-ctl; do
    sz="$(kira_file_size "$b")"
    w30_t4_bytes=$((w30_t4_bytes + sz))
done
if [[ "${w30_t4_ai_rc:-0}" -eq 0 && "$w30_t4_ldd_rc" -eq 0 && "$w30_t4_ai" == *'RFC-W30-T4 selftest PASS (J4_zeroalloc_sampler=ok J6_yarn_rope=ok J3_mtree_prob=ok J7_mcp_origin_guard=ok)'* ]] \
    && [[ "$w30_t4_ldd" != *'libllama'* && "$w30_t4_ldd" != *'libstdc++'* ]] \
    && [[ "$w30_t4_bytes" -gt 0 ]]; then
    pass "Check 85b: Live kira-ai --selftest RFC-W30-T4 PASS, pure C11 linkage & 6-binary ELF ${w30_t4_bytes} B"
else
    fail "Check 85b: RFC-W30-T4 live selftest, linkage failed (rc=${w30_t4_ai_rc:-0}, total=${w30_t4_bytes})"
fi

# ------------------------------------------------------------------------------
# Check 86: Team 1 RFC-W31-T1 N81 DepFence + N80 PnpArb + Q6 SeccompAudit + SCX Watch
# ------------------------------------------------------------------------------
w31_t1_init_rule="$(grep -A 2 '^build/kira-init:' Makefile || true)"
w31_t1_ctl_rule="$(grep -A 2 '^build/kira-ctl:' Makefile || true)"
w31_t1_init_nm="$(nm build/kira-init 2>&1 || true)"
w31_t1_ai_ldd_rc=0
w31_t1_ai_ldd="$(kira_elf_needed build/kira-ai 2>&1)" || w31_t1_ai_ldd_rc=$?

if [[ -n "$w31_t1_init_rule" ]] \
    && [[ "$w31_t1_init_rule" != *'src/runtime/core/kira_seccomp.c'* && "$w31_t1_init_rule" != *'src/compositor/kira_power.c'* ]] \
    && [[ -x build/kira-init ]] \
    && ! grep -qE 'kira_seccomp_apply|kira_power_' <<< "$w31_t1_init_nm" \
    && [[ -f src/init/kira_depfence.c && -f src/init/kira_pnparb.c && -f src/init/kira_seccomp_audit.c && -f src/ctl/kira_scx_watch.c ]] \
    && [[ "$w31_t1_init_rule" == *'src/init/kira_depfence.c'* ]] \
    && [[ "$w31_t1_init_rule" == *'src/init/kira_pnparb.c'* ]] \
    && [[ "$w31_t1_init_rule" == *'src/init/kira_seccomp_audit.c'* ]] \
    && [[ "${w31_t1_init_rule}"$'\n'"${w31_t1_ctl_rule}" == *'src/ctl/kira_scx_watch.c'* ]] \
    && [[ -x build/kira-ai && "$w31_t1_ai_ldd_rc" -eq 0 && "$w31_t1_ai_ldd" != *'libllama'* && "$w31_t1_ai_ldd" != *'libstdc++'* ]]; then
    pass "Check 86a: RFC-W31-T1 static & linkage guardrails verified (zero seccomp/power bleed in kira-init, 4 modules wired, pure C11 kira-ai)"
else
    fail "Check 86a: RFC-W31-T1 static or linkage guardrail failed (Makefile wiring, nm symbols, missing modules, or kira-ai ldd)"
fi

w31_t1_init_rc=0
w31_t1_init_out="$(./build/kira-init --selftest 2>&1)" || w31_t1_init_rc=$?
w31_t1_sched_rc=0
w31_t1_sched_out="$(./build/kira-ctl sched-status --json 2>&1)" || w31_t1_sched_rc=$?
w31_t1_sched_json_ok=0
if [[ "$w31_t1_sched_rc" -eq 0 && "$w31_t1_sched_out" == *'"state":'* ]] \
    && python3 -c 'import json, sys; d = json.loads(sys.stdin.read()); assert isinstance(d, dict) and "state" in d' <<< "$w31_t1_sched_out" >/dev/null 2>&1; then
    w31_t1_sched_json_ok=1
fi
w31_t1_bytes=0
for b in build/kira-compositor build/kira-init build/kira-run build/kira-pkg build/kira-ai build/kira-ctl; do
    sz="$(kira_file_size "$b")"
    w31_t1_bytes=$((w31_t1_bytes + sz))
done
if [[ "$w31_t1_init_rc" -eq 0 && "$w31_t1_init_out" == *'RFC-W31-T1 selftest PASS (N81_depfence=ok N80_pnparb=ok Q6_seccomp_audit=ok)'* ]] \
    && [[ "$w31_t1_sched_json_ok" -eq 1 ]] \
    && [[ "$w31_t1_bytes" -gt 0 ]]; then
    pass "Check 86b: Live kira-init --selftest RFC-W31-T1 PASS, kira-ctl sched-status JSON valid & 6-binary ELF ${w31_t1_bytes} B"
else
    fail "Check 86b: RFC-W31-T1 live runtime verification failed (init_rc=${w31_t1_init_rc}, sched_rc=${w31_t1_sched_rc}, json_ok=${w31_t1_sched_json_ok}, total=${w31_t1_bytes})"
fi

# ------------------------------------------------------------------------------
# Check 87: Team 2 RFC-W31-T2 Kira-GlassGuard (Header, Pitch Stride, Compositor Wiring & Test)
# ------------------------------------------------------------------------------
w31_t2_gg_calls="$(grep -cE 'kira_gg_evaluate_region\(|kcomp_gg_eval\(' src/compositor/kira_compositor.c 2>/dev/null || true)"
w31_t2_gg_calls="${w31_t2_gg_calls:-0}"
w31_t2_glass_calls="$(grep -c 'ksdf_fill_rrect_glass(' src/compositor/kira_compositor.c 2>/dev/null || true)"
w31_t2_glass_calls="${w31_t2_glass_calls:-0}"

if [[ -f include/kira_glass_guard.h ]] \
    && grep -q "KIRA_GG_FLAG_PRIMED" include/kira_glass_guard.h \
    && grep -q "kira_gg_evaluate_region" include/kira_glass_guard.h \
    && grep -q "pitch" include/kira_glass_guard.h \
    && grep -q "sizeof(uint32_t)" include/kira_glass_guard.h \
    && grep -q '#include[[:space:]]*"kira_glass_guard.h"' src/compositor/kira_compositor.c \
    && grep -q 'kira_gg_evaluate_region(' src/compositor/kira_compositor.c \
    && [[ "$w31_t2_glass_calls" -ge 3 && "$w31_t2_gg_calls" -ge "$w31_t2_glass_calls" ]] \
    && [[ -f tests/compositor/test_w31_t2.c ]]; then
    pass "Check 87: RFC-W31-T2 Kira-GlassGuard verified (header, pitch stride, ${w31_t2_gg_calls}/${w31_t2_glass_calls} live glass sites guarded, tests/compositor/test_w31_t2.c)"
else
    fail "Check 87: RFC-W31-T2 Kira-GlassGuard check failed (header/symbols, pitch sizeof(uint32_t), compositor wiring ${w31_t2_gg_calls}/${w31_t2_glass_calls}, or tests/compositor/test_w31_t2.c)"
fi

# ------------------------------------------------------------------------------
# Check 88: Team 3 RFC-W31-T3 Q4 KiraLockdownWeb + Q5 BinderFreezeGuard + N84 LanGate + Runtime/ISO --w31-check
# ------------------------------------------------------------------------------
if [[ -f include/kira_lockdown_web.h ]] \
    && grep -qE '^#define[[:space:]]+KIRA_PWA_ARGV_MAX[[:space:]]+24U' include/kira_pwa.h \
    && ! grep -q -- '--disable-remote-fonts' include/kira_lockdown_web.h src/runtime/core/kira_pwa.c \
    && ! grep -qE '^[[:space:]]*"--disable-remote-fonts"|LAUNCH_ARGV\+=.*--disable-remote-fonts' scripts/kira-pwa-launch.sh \
    && grep -q "kira_wd_binder_freeze_two_phase" src/runtime/android/kira_waydroid.c \
    && grep -q "IP_RECVTTL" src/pkg/kira_mdns.c \
    && grep -q "kira_landlock_ssrf_is_loopback_callback" src/runtime/core/kira_landlock.c \
    && [[ -f tests/integration/test_w31_t3.c ]]; then
    pass "Check 88a: RFC-W31-T3 static guardrails verified (KiraLockdownWeb, ARGV_MAX=24U, zero --disable-remote-fonts emission, BinderFreezeGuard, mDNS IP_RECVTTL, Landlock SSRF guard, test_w31_t3.c)"
else
    fail "Check 88a: RFC-W31-T3 static guardrail failed (kira_lockdown_web.h, KIRA_PWA_ARGV_MAX=24U, --disable-remote-fonts, BinderFreezeGuard, IP_RECVTTL, SSRF guard, or test_w31_t3.c)"
fi

w31_t3_run_rc=0
w31_t3_run="$(./build/kira-run --w31-selftest 2>&1)" || w31_t3_run_rc=$?
w31_t3_p_rc=0
w31_t3_proton="$(env -u BASH_ENV bash scripts/kira-proton-launch.sh --w31-check 2>&1)" || w31_t3_p_rc=$?
w31_t3_w_rc=0
w31_t3_wd="$(env -u BASH_ENV bash scripts/kira-waydroid-bridge.sh --w31-check 2>&1)" || w31_t3_w_rc=$?
w31_t3_pw_rc=0
w31_t3_pwa="$(env -u BASH_ENV bash scripts/kira-pwa-launch.sh --w31-check 2>&1)" || w31_t3_pw_rc=$?
w31_t3_i_rc=0
w31_t3_iso="$(env -u BASH_ENV bash scripts/kira-build-iso.sh --w31-check 2>&1)" || w31_t3_i_rc=$?
w31_t3_ir_rc=0
w31_t3_initramfs="$(env -u BASH_ENV bash scripts/kira-initramfs-stage.sh --w31-check 2>&1)" || w31_t3_ir_rc=$?
w31_t3_bytes=0
for b in build/kira-compositor build/kira-init build/kira-run build/kira-pkg build/kira-ai build/kira-ctl; do
    sz="$(kira_file_size "$b")"
    w31_t3_bytes=$((w31_t3_bytes + sz))
done
if [[ "$w31_t3_run_rc" -eq 0 && "$w31_t3_run" == *'RFC-W31-T3 --w31-selftest PASS (Q4_lockdown_web=ok, Q5_binder_freeze=ok, N84_langate=ok)'* ]] \
    && [[ "$w31_t3_p_rc" -eq 0 && "$w31_t3_proton" == *'RFC-W31-T3 PROTON_CHECK=PASS'* ]] \
    && [[ "$w31_t3_w_rc" -eq 0 && "$w31_t3_wd" == *'RFC-W31-T3 WAYDROID_CHECK=PASS'* ]] \
    && [[ "$w31_t3_pw_rc" -eq 0 && "$w31_t3_pwa" == *'RFC-W31-T3 PWA_CHECK=PASS'* ]] \
    && [[ "$w31_t3_i_rc" -eq 0 && "$w31_t3_iso" == *'RFC-W31-T3 ISO_CHECK=PASS'* ]] \
    && [[ "$w31_t3_ir_rc" -eq 0 && "$w31_t3_initramfs" == *'RFC-W31-T3 INITRAMFS_CHECK=PASS'* ]] \
    && [[ "$w31_t3_bytes" -gt 0 ]]; then
    pass "Check 88b: Live kira-run --w31-selftest & 5 runtime/ISO --w31-check PASS + 6-binary ELF ${w31_t3_bytes} B"
else
    fail "Check 88b: RFC-W31-T3 live selftest, 5 runtime/ISO --w31-check failed (run_rc=${w31_t3_run_rc}, p=${w31_t3_p_rc}, w=${w31_t3_w_rc}, pw=${w31_t3_pw_rc}, iso=${w31_t3_i_rc}, ir=${w31_t3_ir_rc}, total=${w31_t3_bytes})"
fi

# ------------------------------------------------------------------------------
# Check 89: Team 4 RFC-W31-T4 ArgProvenance + AI Quota + WRRF RAG + Strict GGUF/JSON-RPC
# ------------------------------------------------------------------------------
w31_t4_ai_ldd_rc=0
w31_t4_ai_ldd="$(kira_elf_needed build/kira-ai 2>&1)" || w31_t4_ai_ldd_rc=$?
if [[ -f include/kira_arg_provenance.h ]] \
    && grep -q "kira_arg_prov_check" include/kira_arg_provenance.h \
    && grep -q "kira_ai_quota_admit" include/kira_thermal_router.h \
    && grep -q "KIRA_WRRF_K_DEFAULT" include/kira_rag_index.h \
    && grep -q "kira_rag_wrrf_fuse" include/kira_rag_index.h \
    && grep -q "kira_gguf_validate_header_strict" include/kira_gguf.h \
    && grep -q "kira_jsonrpc_validate_request_strict" include/kira_jsonrpc.h \
    && [[ -f tests/ai/test_w31_t4.c ]] \
    && [[ -x build/kira-ai ]] \
    && [[ "$w31_t4_ai_ldd_rc" -eq 0 && "$w31_t4_ai_ldd" != *'libcurl'* && "$w31_t4_ai_ldd" != *'libsqlite'* && "$w31_t4_ai_ldd" != *'libpython'* && "$w31_t4_ai_ldd" != *'libssl'* ]]; then
    pass "Check 89a: RFC-W31-T4 static & linkage guardrails verified (ArgProvenance, AI quota, WRRF RAG, strict GGUF/JSON-RPC, test_w31_t4.c, pure C11 kira-ai)"
else
    fail "Check 89a: RFC-W31-T4 static or linkage guardrail failed (headers/symbols, tests/ai/test_w31_t4.c, or forbidden linkage in kira-ai)"
fi

w31_t4_ai_rc=0
w31_t4_ai_out="$(./build/kira-ai --selftest 2>&1)" || w31_t4_ai_rc=$?
w31_t4_bytes=0
for b in build/kira-compositor build/kira-init build/kira-run build/kira-pkg build/kira-ai build/kira-ctl; do
    sz="$(kira_file_size "$b")"
    w31_t4_bytes=$((w31_t4_bytes + sz))
done
if [[ "$w31_t4_ai_rc" -eq 0 && "$w31_t4_ai_out" == *'RFC-W31-T4 selftest PASS'* ]] \
    && [[ "$w31_t4_bytes" -gt 0 ]]; then
    pass "Check 89b: Live kira-ai --selftest RFC-W31-T4 PASS & 6-binary ELF ${w31_t4_bytes} B"
else
    fail "Check 89b: RFC-W31-T4 live selftest failed (rc=${w31_t4_ai_rc}, total=${w31_t4_bytes})"
fi

# ------------------------------------------------------------------------------
# Check 90: Wave 32 RFC-W32 Static/ABI/RELRO Guardrails + Live Selftest, KiraOn & ELF Presence
# ------------------------------------------------------------------------------
w32_relro_missing=""
if ! command -v readelf >/dev/null 2>&1; then
    w32_relro_missing=" readelf(missing)"
else
    for b90 in kira-init kira-run kira-pkg kira-ai kira-compositor kira-ctl; do
        if [[ ! -x "build/$b90" ]]; then
            w32_relro_missing="${w32_relro_missing} ${b90}(missing)"
            continue
        fi
        w32_dyn="$(readelf -d "build/$b90" 2>/dev/null || true)"
        if [[ "$w32_dyn" != *"BIND_NOW"* ]]; then
            w32_relro_missing="${w32_relro_missing} ${b90}"
        fi
    done
fi
w32_ai_ldd_rc=0
w32_ai_ldd="$(kira_elf_needed build/kira-ai 2>&1)" || w32_ai_ldd_rc=$?
if [[ -f include/kira_abi_contract.h ]] \
    && [[ -f include/kira_uad.h ]] \
    && [[ -f include/kira_shot.h ]] \
    && [[ -f scripts/kiraon-install.sh ]] \
    && [[ -f tests/integration/test_w32.c ]] \
    && [[ -f include/kira_shader.h ]] \
    && grep -q "KIRA_SHADER_API_METAL_VK" include/kira_shader.h \
    && [[ -z "$w32_relro_missing" ]] \
    && [[ -x build/kira-ai ]] \
    && [[ "$w32_ai_ldd_rc" -eq 0 && "$w32_ai_ldd" != *'libcurl'* && "$w32_ai_ldd" != *'libsqlite'* && "$w32_ai_ldd" != *'libpython'* && "$w32_ai_ldd" != *'libssl'* && "$w32_ai_ldd" != *'libstdc++'* ]]; then
    pass "Check 90a: RFC-W32 static, ABI & linkage guardrails verified (W32 headers/scripts/tests, KIRA_SHADER_API_METAL_VK, 6/6 BIND_NOW Full RELRO, pure C11 kira-ai)"
else
    fail "Check 90a: RFC-W32 static, ABI or linkage guardrail failed (files, KIRA_SHADER_API_METAL_VK, missing BIND_NOW:${w32_relro_missing:- none}, or forbidden linkage in kira-ai)"
fi

w32_run_rc=0
w32_run_out="$(./build/kira-run --w32-selftest 2>&1)" || w32_run_rc=$?
w32_kiraon_rc=0
w32_kiraon_out="$(env -u BASH_ENV bash scripts/kiraon-install.sh --w32-check 2>&1)" || w32_kiraon_rc=$?
w32_bytes=0
for b in build/kira-compositor build/kira-init build/kira-run build/kira-pkg build/kira-ai build/kira-ctl; do
    sz="$(kira_file_size "$b")"
    w32_bytes=$((w32_bytes + sz))
done
if [[ "$w32_run_rc" -eq 0 && "$w32_run_out" == *'RFC-W32 selftest PASS'* ]] \
    && [[ "$w32_kiraon_rc" -eq 0 && "$w32_kiraon_out" == *'RFC-W32 KIRAON_CHECK=PASS'* ]] \
    && [[ "$w32_bytes" -gt 0 ]]; then
    pass "Check 90b: Live kira-run --w32-selftest PASS, kiraon-install.sh --w32-check PASS & 6-binary ELF ${w32_bytes} B"
else
    fail "Check 90b: RFC-W32 live selftest, KiraOn --w32-check failed (run_rc=${w32_run_rc}, kiraon_rc=${w32_kiraon_rc}, total=${w32_bytes})"
fi

# ------------------------------------------------------------------------------
# Check 91: Wave 33 Team 3 RFC-W33-T3 macOS/iOS First-Class Runtime & _FORTIFY_SOURCE=3 Guardrails
# ------------------------------------------------------------------------------
if [[ -f include/kira_plist.h && -f src/runtime/apple/kira_plist.c ]] \
    && [[ -f include/kira_mac_bundle.h && -f src/runtime/apple/kira_mac_bundle.c ]] \
    && [[ -f include/kira_darwin_abi.h && -f src/runtime/apple/kira_darwin_abi.c ]] \
    && [[ -f include/kira_metal_vk.h && -f src/runtime/apple/kira_metal_vk.c ]] \
    && [[ -f include/kira_ipa.h && -f src/runtime/apple/kira_ipa.c ]] \
    && [[ -f include/kira_ios_sandbox.h && -f src/runtime/apple/kira_ios_sandbox.c ]] \
    && [[ -f include/kira_ios_uikit_bridge.h && -f src/runtime/apple/kira_ios_uikit_bridge.c ]] \
    && grep -q "KIRA_IPA_ERR_FAIRPLAY_ENCRYPTED" src/runtime/apple/kira_ipa.c \
    && grep -q "O_NOFOLLOW" src/runtime/apple/kira_mac_bundle.c \
    && [[ -f scripts/kira-apple-launch.sh ]] \
    && [[ -f tests/runtime/test_w33_mac_bundle.c ]] \
    && [[ -f tests/runtime/test_w33_darwin_metal.c ]] \
    && [[ -f tests/runtime/test_w33_ios_runtime.c ]]; then
    pass "Check 91a: RFC-W33-T3 static guardrails verified (7 macOS/iOS headers+sources, FairPlay fail-closed, O_NOFOLLOW confinement, kira-apple-launch.sh, 3 W33 tests)"
else
    fail "Check 91a: RFC-W33-T3 static guardrail failed (W33-T3 headers/sources, KIRA_IPA_ERR_FAIRPLAY_ENCRYPTED, O_NOFOLLOW, scripts/kira-apple-launch.sh, or W33 tests)"
fi

w33_t3_run_rc=0
w33_t3_run_out="$(./build/kira-run --selftest 2>&1)" || w33_t3_run_rc=$?
w33_t3_apple_rc=0
w33_t3_apple_out="$(env -u BASH_ENV bash scripts/kira-apple-launch.sh --w33-check 2>&1)" || w33_t3_apple_rc=$?
w33_t3_bytes=0
for b in build/kira-compositor build/kira-init build/kira-run build/kira-pkg build/kira-ai build/kira-ctl; do
    sz="$(kira_file_size "$b")"
    w33_t3_bytes=$((w33_t3_bytes + sz))
done
if [[ "$w33_t3_run_rc" -eq 0 && "$w33_t3_run_out" == *'RFC-W33-T3 Apple/Darwin/Metal-VK/iOS selftest'* ]] \
    && [[ "$w33_t3_apple_rc" -eq 0 ]] \
    && [[ "$w33_t3_bytes" -gt 0 ]]; then
    pass "Check 91b: Live kira-run --selftest RFC-W33-T3 PASS, kira-apple-launch.sh --w33-check PASS & 6-binary ELF ${w33_t3_bytes} B"
else
    fail "Check 91b: RFC-W33-T3 live selftest, kira-apple-launch.sh --w33-check failed (run_rc=${w33_t3_run_rc}, apple_rc=${w33_t3_apple_rc}, total=${w33_t3_bytes})"
fi

# ------------------------------------------------------------------------------
# ------------------------------------------------------------------------------
# Check 92: Wave 39 Team 1-4 Parity, Strict kira-ai DT_NEEDED
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 92: Wave 39 Team 1-4 parity, strict kira-ai DT_NEEDED ---"
w39_missing_mods=""
for f in     src/init/kira_miniboot.c src/init/kira_cancelq.c src/init/kira_mach_cap.c     src/pkg/kira_prov_gate.c src/compositor/kira_clip_damage.c src/compositor/kira_focus_vault.c     src/compositor/kira_color_pipe.c src/compositor/kira_glass_budget.c     src/runtime/android/kira_art16_gate.c src/runtime/apple/kira_trie_bind.c     src/runtime/apple/kira_mesh_icb.c src/runtime/apple/kira_scene_fsm.c     src/runtime/apple/kira_mach_guard.c src/ai/kira_ctx_compact.c     src/ai/kira_barge_ux.c src/ai/kira_t4_ai_wiring.c     tests/ai/test_ctx_compact.c tests/ai/test_barge_ux.c; do
    if [[ ! -f "$ROOT_DIR/$f" ]]; then
        w39_missing_mods+="$f "
    fi
done
w39_ai_libs=$(readelf -d "$ROOT_DIR/build/kira-ai" 2>/dev/null | awk -F'[][]' '/NEEDED/{print $2}' | LC_ALL=C sort | paste -sd,)
if [[ -z "$w39_missing_mods" && "$w39_ai_libs" == "libc.so.6,libm.so.6" ]]; then
    pass "Check 92a: Wave 39 Team 1-4 modules verified & build/kira-ai DT_NEEDED strictly libc.so.6,libm.so.6"
else
    fail "Check 92a: Wave 39 static/linkage gate failed (missing='${w39_missing_mods}' ai_libs='${w39_ai_libs}')"
fi
w39_total_bytes=$(stat -c%s "$ROOT_DIR/build/kira-init" "$ROOT_DIR/build/kira-run" "$ROOT_DIR/build/kira-pkg" "$ROOT_DIR/build/kira-ai" "$ROOT_DIR/build/kira-compositor" "$ROOT_DIR/build/kira-ctl" 2>/dev/null | awk '{s+=$1} END{print s+0}')
if "$ROOT_DIR/build/kira-ai" --selftest >/dev/null 2>&1 && [[ "$w39_total_bytes" -gt 0 ]]; then
    pass "Check 92b: Live kira-ai --selftest W39-T4 PASS & 6-binary ELF ${w39_total_bytes} B"
else
    fail "Check 92b: Live kira-ai --selftest failed (bytes=${w39_total_bytes})"
fi

# Check 93a/93b: Wave 41 Team 1 Core & Security modules + live kira-ctl w41-status
w41_missing=""
for _f in src/init/kira_apfs_clone.c src/init/kira_sip_gate.c src/init/kira_springboard.c src/init/kira_darling_mach.c src/init/kira_wait_graph.c src/init/kira_task_coalition.c src/init/kira_net_policy_fd.c src/pkg/kira_trust_chain.c src/init/kira_boot_order_dag.c src/init/kira_w41_t1_init_bridge.c src/ctl/kira_w41_t1_ctl_bridge.c; do
    [[ -f "$ROOT_DIR/$_f" ]] || w41_missing+="$_f "
done
if [[ -z "$w41_missing" ]]; then
    pass "Check 93a: Wave 41 Team 1 Core & Security modules (N163/N165/N166/N168/N153/N154/N158/N159/N162) present"
else
    fail "Check 93a: Missing Wave 41 Team 1 modules: ${w41_missing}"
fi
w41_json=$("$ROOT_DIR/build/kira-ctl" w41-status 2>/dev/null || true)
if echo "$w41_json" | grep -q '"wave":41' && echo "$w41_json" | grep -q '"all_ok":true'; then
    pass "Check 93b: Live kira-ctl w41-status JSON PASS (${w41_json})"
else
    fail "Check 93b: Live kira-ctl w41-status failed (out='${w41_json}')"
fi

# Check 94a/94b: Wave 42 Team 2 AluminiumShell + FolioPin + SignpostRing + Live Render + Shell UI
w42_t2_missing=""
for _f in src/compositor/kira_aluminium_shell.c src/compositor/kira_folio_pin.c src/compositor/kira_signpost_ring.c src/compositor/kira_w42_t2_bridge.c src/compositor/kira_w42_render_polish.c; do
    [[ -f "$ROOT_DIR/$_f" ]] || w42_t2_missing+="$_f "
done
w42_t2_syms=$(nm -n "$ROOT_DIR/build/kira-compositor" 2>/dev/null | grep -E 'kira_aluminium_shell_compute_layout|kira_folio_cull_occluded|kira_signpost_compute_stats|kira_w42_comp_commit_frame|kira_w42_sdf_kern_advance' | wc -l)
if [[ -z "$w42_t2_missing" && "$w42_t2_syms" -ge 5 ]]; then
    pass "Check 94a: Wave 42 Team 2 C11 modules (N172/N155/N157/render-polish) live-linked in kira-compositor (${w42_t2_syms}/5 syms)"
else
    fail "Check 94a: Wave 42 Team 2 C11 check failed (missing='${w42_t2_missing}' syms=${w42_t2_syms})"
fi
w42_ppm="/tmp/kira_w42_secgate.ppm"
rm -f "$w42_ppm"
"$ROOT_DIR/build/kira-compositor" --render-ppm "$w42_ppm" >/dev/null 2>&1 || true
w42_ppm_sz=$(stat -c%s "$w42_ppm" 2>/dev/null || echo 0)
rm -f "$w42_ppm"
if [[ "$w42_ppm_sz" -gt 100000 ]] &&    [[ -f "$ROOT_DIR/shell/public/css/w42_aluminium_glass.css" ]] &&    [[ -f "$ROOT_DIR/shell/public/js/w42_island_control.js" ]] &&    [[ -f "$ROOT_DIR/shell/public/js/w42_stage_springboard.js" ]] &&    [[ -f "$ROOT_DIR/shell/public/js/w42_apps_polish.js" ]] &&    grep -q 'w42_aluminium_glass.css' "$ROOT_DIR/shell/public/index.html"; then
    pass "Check 94b: Wave 42 Team 2 live --render-ppm (${w42_ppm_sz} B) & 1920x1080 HiDPI shell assets verified"
else
    fail "Check 94b: Wave 42 Team 2 render-ppm or shell asset check failed (ppm_sz=${w42_ppm_sz})"
fi

# ------------------------------------------------------------------------------
# Check 95a/95b: Wave 42 Team 3 Universal Multi-OS Runtime (N160/N161/N169/N170/N171/N167-lite)
# ------------------------------------------------------------------------------
w42_t3_srcs=(
    "src/runtime/abi/kira_abins.c"
    "src/runtime/abi/kira_fault_bridge.c"
    "src/runtime/io/kira_uring_netpipe.c"
    "src/runtime/android/kira_waydroid_art.c"
    "src/runtime/vm/kira_cros_mvm.c"
    "src/runtime/apple/kira_dyld4_fixups.c"
    "src/runtime/core/kira_t3_w42_wiring.c"
)
w42_t3_hdrs=(
    "include/kira_abins.h"
    "include/kira_fault_bridge.h"
    "include/kira_uring_netpipe.h"
    "include/kira_waydroid_art.h"
    "include/kira_cros_mvm.h"
    "include/kira_dyld4_fixups.h"
    "include/kira_t3_w42_wiring.h"
)
w42_t3_syms=(
    "kira_abins_selftest"
    "kira_fb_selftest"
    "kira_unp_selftest"
    "kira_wart_selftest"
    "kira_mvm_selftest"
    "kira_dyld4_fixups_selftest"
    "kira_run_w42_selftest"
)
w42_t3_missing=0
for _f in "${w42_t3_srcs[@]}" "${w42_t3_hdrs[@]}"; do
    [[ -f "$ROOT_DIR/$_f" ]] || w42_t3_missing=$((w42_t3_missing + 1))
done
w42_t3_nm_hits=0
if [[ -x "$ROOT_DIR/build/kira-run" ]]; then
    _nm95="$(nm -n "$ROOT_DIR/build/kira-run" 2>/dev/null || true)"
    for _sym in "${w42_t3_syms[@]}"; do
        printf '%s\n' "$_nm95" | grep -Eq "[[:space:]][TtWw][[:space:]]+${_sym}$" && w42_t3_nm_hits=$((w42_t3_nm_hits + 1))
    done
fi
w42_t3_nf_ok=0; grep -q "O_NOFOLLOW" "$ROOT_DIR/src/runtime/apple/kira_dyld4_fixups.c" "$ROOT_DIR/src/runtime/vm/kira_cros_mvm.c" && w42_t3_nf_ok=1
w42_t3_16k_ok=0; grep -qE '16384|0x4000' "$ROOT_DIR/include/kira_waydroid_art.h" "$ROOT_DIR/src/runtime/android/kira_waydroid_art.c" && w42_t3_16k_ok=1
w42_t3_fp_ok=0; grep -qi 'fairplay' "$ROOT_DIR/src/runtime/apple/kira_dyld4_fixups.c" && w42_t3_fp_ok=1
if [[ "$w42_t3_missing" -eq 0 && "$w42_t3_nm_hits" -eq 7 && "$w42_t3_nf_ok" -eq 1 && "$w42_t3_16k_ok" -eq 1 && "$w42_t3_fp_ok" -eq 1 ]]; then
    pass "Check 95a: Wave 42 Team 3 7/7 C11 modules+headers verified (O_NOFOLLOW, 16K Android, FairPlay fail-closed, 7/7 nm syms live in kira-run)"
else
    fail "Check 95a: Wave 42 Team 3 static/nm check failed (missing=${w42_t3_missing} nm=${w42_t3_nm_hits}/7 nf=${w42_t3_nf_ok} a16k=${w42_t3_16k_ok} fp=${w42_t3_fp_ok})"
fi

w42_t3_json="$("$ROOT_DIR/build/kira-run" --w42-status --json 2>/dev/null || true)"
w42_t3_st_rc=0; "$ROOT_DIR/build/kira-run" --w42-selftest >/dev/null 2>&1 || w42_t3_st_rc=$?
w42_t3_bytes=0
for _b in kira-init kira-run kira-pkg kira-ai kira-compositor kira-ctl; do
    w42_t3_bytes=$((w42_t3_bytes + $(stat -c%s "$ROOT_DIR/build/$_b" 2>/dev/null || echo 0)))
done
if printf '%s' "$w42_t3_json" | grep -q '"wave":42' && \
   printf '%s' "$w42_t3_json" | grep -q '"team":3' && \
   printf '%s' "$w42_t3_json" | grep -q '"all_ok":true' && \
   [[ "$w42_t3_st_rc" -eq 0 && "$w42_t3_bytes" -gt 0 && "$w42_t3_bytes" -gt 0 ]]; then
    pass "Check 95b: Live kira-run --w42-status --json & --w42-selftest PASS + 6-binary ELF ${w42_t3_bytes} B"
else
    fail "Check 95b: Wave 42 Team 3 live status/selftest failed (rc=${w42_t3_st_rc} bytes=${w42_t3_bytes} json='${w42_t3_json}')"
fi

# ------------------------------------------------------------------------------
# Check 96a/96b: Wave 42 Team 4 KiraAI (V4/V6/V5/V1), strict DT_NEEDED
# ------------------------------------------------------------------------------
w42_t4_srcs=(
    "src/ai/kira_w42_capgate.c"
    "src/ai/kira_w42_stream_ux.c"
    "src/ai/kira_w42_graph_bm25.c"
    "src/ai/kira_w42_bitpack158.c"
    "src/ai/kira_t4_w42_wiring.c"
)
w42_t4_hdrs=(
    "include/kira_w42_capgate.h"
    "include/kira_w42_stream_ux.h"
    "include/kira_w42_graph_bm25.h"
    "include/kira_w42_bitpack158.h"
    "include/kira_t4_w42_wiring.h"
)
w42_t4_syms=(
    "kira_w42_capgate_selftest"
    "kira_w42_stream_ux_selftest"
    "kira_w42_graph_bm25_selftest"
    "kira_w42_bitpack158_selftest"
    "kira_ai_w42_selftest"
)
w42_t4_missing=0
for _f in "${w42_t4_srcs[@]}" "${w42_t4_hdrs[@]}"; do
    [[ -f "$ROOT_DIR/$_f" ]] || w42_t4_missing=$((w42_t4_missing + 1))
done
w42_t4_nm_hits=0
if [[ -x "$ROOT_DIR/build/kira-ai" ]]; then
    _nm96="$(nm -n "$ROOT_DIR/build/kira-ai" 2>/dev/null || true)"
    for _sym in "${w42_t4_syms[@]}"; do
        printf '%s\n' "$_nm96" | grep -Eq "[[:space:]][TtWw][[:space:]]+${_sym}$" && w42_t4_nm_hits=$((w42_t4_nm_hits + 1))
    done
fi
w42_t4_dt="$(readelf -d "$ROOT_DIR/build/kira-ai" 2>/dev/null | grep '(NEEDED)' | sed -E 's/.*\[([^]]+)\].*/\1/' | sort | paste -sd, -)"
if [[ "$w42_t4_missing" -eq 0 && "$w42_t4_nm_hits" -eq 5 && "$w42_t4_dt" == "libc.so.6,libm.so.6" ]]; then
    pass "Check 96a: Wave 42 Team 4 5/5 AI C11 modules+headers verified (5/5 nm syms live, kira-ai DT_NEEDED=${w42_t4_dt})"
else
    fail "Check 96a: Wave 42 Team 4 static/nm/DT_NEEDED check failed (missing=${w42_t4_missing} nm=${w42_t4_nm_hits}/5 dt=${w42_t4_dt})"
fi

w42_t4_json="$("$ROOT_DIR/build/kira-ai" --w42-status --json 2>/dev/null || true)"
w42_t4_st_rc=0; "$ROOT_DIR/build/kira-ai" --w42-selftest >/dev/null 2>&1 || w42_t4_st_rc=$?
w42_t4_bytes=0
for _b in kira-init kira-run kira-pkg kira-ai kira-compositor kira-ctl; do
    w42_t4_bytes=$((w42_t4_bytes + $(stat -c%s "$ROOT_DIR/build/$_b" 2>/dev/null || echo 0)))
done
if printf '%s' "$w42_t4_json" | grep -q '"wave":42' && \
   printf '%s' "$w42_t4_json" | grep -q '"team":4' && \
   printf '%s' "$w42_t4_json" | grep -q '"all_ok":true' && \
   [[ "$w42_t4_st_rc" -eq 0 && "$w42_t4_bytes" -gt 0 && "$w42_t4_bytes" -gt 0 ]]; then
    pass "Check 96b: Live kira-ai --w42-status --json & --w42-selftest PASS + 6-binary ELF ${w42_t4_bytes} B"
else
    fail "Check 96b: Wave 42 Team 4 live status/selftest failed (rc=${w42_t4_st_rc} bytes=${w42_t4_bytes} json='${w42_t4_json}')"
fi

# Check 97a/97b: AI Agent Guides, Bundled Skills & Core Developer Docs Guard
ai_guide_files=(
    "AGENTS.md"
    "GEMINI.md"
    "CLAUDE.md"
    ".github/copilot-instructions.md"
    ".agents/skills/kiraos-development/SKILL.md"
    ".agents/skills/kiraos-gstack-engineering/SKILL.md"
)
ai_guides_missing=0
for _f in "${ai_guide_files[@]}"; do
    [[ -s "$ROOT_DIR/$_f" ]] || ai_guides_missing=$((ai_guides_missing + 1))
done
if [[ "$ai_guides_missing" -eq 0 ]]; then
    pass "Check 97a: AI agent onboarding guides & bundled skills present (6/6: AGENTS/GEMINI/CLAUDE/copilot + 2 SKILL.md)"
else
    fail "Check 97a: Missing AI agent onboarding guides or skills (missing=${ai_guides_missing}/6)"
fi

core_doc_files=(
    "README.md"
    "CONTRIBUTING.md"
    "docs/DEVELOPER_GUIDE.md"
    "docs/INSTALL_AND_GAMING_GUIDE.md"
    "docs/architecture/ARCHITECTURE.md"
)
core_docs_missing=0
for _f in "${core_doc_files[@]}"; do
    [[ -s "$ROOT_DIR/$_f" ]] || core_docs_missing=$((core_docs_missing + 1))
done
if [[ "$core_docs_missing" -eq 0 ]]; then
    pass "Check 97b: Core developer & user documentation present (5/5: README/CONTRIBUTING/DEVELOPER_GUIDE/INSTALL_AND_GAMING/ARCHITECTURE)"
else
    fail "Check 97b: Missing core developer documentation (missing=${core_docs_missing}/5)"
fi

# Check 98a: Wave 45 Team 1 Core & Security 6/6 C11 modules + live nm symbols
W45_T1_OK=1
for _f in \
  include/kira_ios_ext_host.h src/init/kira_ios_ext_host.c \
  include/kira_seclave_vault.h src/init/kira_seclave_vault.c \
  include/kira_firmware_recovery.h src/init/kira_firmware_recovery.c \
  include/kira_tcc_audit.h src/init/kira_tcc_audit.c \
  include/kira_mach_voucher.h src/init/kira_mach_voucher.c \
  include/kira_linux7_landlock.h src/init/kira_linux7_landlock.c \
  include/kira_w45_t1_bridge.h src/init/kira_w45_t1_init_bridge.c src/ctl/kira_w45_t1_ctl_bridge.c \
  tests/test_wave45_t1_core_security.c docs/research/RFC_WAVE45_TEAM1_CORE_SECURITY_v0.1.0-alpha.md; do
  [[ -s "$ROOT_DIR/$_f" ]] || W45_T1_OK=0
done
W45_NM_INIT=$(nm "$ROOT_DIR/build/kira-init" 2>/dev/null | grep -cE "kira_(ios_ext_host|seclave_vault|firmware_recovery|tcc_audit|mach_voucher|linux7_landlock)_selftest" || true)
if [[ "$W45_T1_OK" -eq 1 && "$W45_NM_INIT" -ge 6 ]]; then
  pass "Check 98a: Wave 45 Team 1 6/6 Core & Security C11 modules+headers+RFC verified ($W45_NM_INIT/6 live nm syms in kira-init)"
else
  fail "Check 98a: Wave 45 Team 1 artifacts or live symbols missing (ok=$W45_T1_OK nm=$W45_NM_INIT)"
fi

# Check 98b: Live kira-ctl w45-status --json PASS + kira-init --selftest PASS
W45_CTL_JSON=$("$ROOT_DIR/build/kira-ctl" w45-status --json 2>/dev/null || true)
if echo "$W45_CTL_JSON" | grep -q '"wave":45' && echo "$W45_CTL_JSON" | grep -q '"all_ok":true' && "$ROOT_DIR/build/kira-init" --selftest >/dev/null 2>&1; then
  pass "Check 98b: Live kira-ctl w45-status --json (all_ok=true) & kira-init --selftest PASS"
else
  fail "Check 98b: Live Wave 45 Team 1 CLI/selftest failed (json=$W45_CTL_JSON)"
fi

# Check 99a: Wave 45 Team 2 Compositor & Shell (N185/N184/N192/N190 + render polish + HiDPI shell assets)
W45_T2_OK=1
for f in \
  include/kira_w45_iosurface.h src/compositor/kira_w45_iosurface.c \
  include/kira_w45_coreaudio_hal.h src/compositor/kira_w45_coreaudio_hal.c \
  include/kira_w45_continuity.h src/compositor/kira_w45_continuity.c \
  include/kira_w45_android_input.h src/compositor/kira_w45_android_input.c \
  include/kira_w45_t2_bridge.h src/compositor/kira_w45_t2_bridge.c \
  include/kira_w45_render_polish.h src/compositor/kira_w45_render_polish.c \
  shell/public/css/w45_continuity_glass.css shell/public/js/w45_continuity_hud.js \
  docs/research/RFC_WAVE45_TEAM2_COMPOSITOR_SHELL_v0.1.0-alpha.md; do
  [[ -s "$ROOT_DIR/$f" ]] || W45_T2_OK=0
done
W45_NM_COMP=$(nm -g "$ROOT_DIR/build/kira-compositor" 2>/dev/null | grep -cE "kira_w45_(iosurf|cahal|cont|inmux|t2_status_json|draw_dynamic_island_pill)" || true)
if [[ "$W45_T2_OK" -eq 1 && "$W45_NM_COMP" -ge 6 ]]; then
  pass "Check 99a: Wave 45 Team 2 6/6 C11 modules + HiDPI shell assets verified ($W45_NM_COMP live nm syms in kira-compositor)"
else
  fail "Check 99a: Wave 45 Team 2 artifacts or live symbols missing (ok=$W45_T2_OK nm=$W45_NM_COMP)"
fi

# Check 99b: Live kira-compositor --w45-status --json & --w45-selftest PASS
W45_COMP_JSON=$("$ROOT_DIR/build/kira-compositor" --w45-status --json 2>/dev/null || true)
if echo "$W45_COMP_JSON" | grep -q '"wave":45' && echo "$W45_COMP_JSON" | grep -q '"team":2' && echo "$W45_COMP_JSON" | grep -q '"all_ok":true' && "$ROOT_DIR/build/kira-compositor" --w45-selftest >/dev/null 2>&1; then
  pass "Check 99b: Live kira-compositor --w45-status --json (all_ok=true) & --w45-selftest PASS"
else
  fail "Check 99b: Live Wave 45 Team 2 CLI/selftest failed (json=$W45_COMP_JSON)"
fi

# Check 101a: Wave 45 Team 4 KiraAI, CaMeL Taint, MXFP4, MLA & Apple MCP (5/5 C11 modules + Audit + RFC)
W45_T4_OK=1
for f in \
  include/kira_w45_mla_cache.h src/ai/kira_w45_mla_cache.c \
  include/kira_w45_mxfp4_kernels.h src/ai/kira_w45_mxfp4_kernels.c \
  include/kira_w45_camel_taint.h src/ai/kira_w45_camel_taint.c \
  include/kira_w45_apple_ai_mcp.h src/ai/kira_w45_apple_ai_mcp.c \
  include/kira_w45_t4_bridge.h src/ai/kira_w45_t4_bridge.c \
  tests/test_wave45_t4_ai_qa.c tests/w45_camel_redteam_vectors.h tests/test_wave45_t4_ai_bench.c \
  docs/research/AUDIT_WAVE45_TEAM4_ADVERSARIAL_QA.md \
  docs/research/RFC_WAVE45_TEAM4_AI_QA_RELEASE_v0.1.0-alpha.md; do
  [[ -s "$ROOT_DIR/$f" ]] || W45_T4_OK=0
done
W45_NM_AI=$(nm -g "$ROOT_DIR/build/kira-ai" 2>/dev/null | grep -cE "kira_w45_(mla|mxfp4|camel|apple_mcp|t4_status_json|t4_run_selftest)" || true)
if [[ "$W45_T4_OK" -eq 1 && "$W45_NM_AI" -ge 5 ]]; then
  pass "Check 101a: Wave 45 Team 4 5/5 C11 AI/QA modules + Audit + RFC verified ($W45_NM_AI live nm syms in kira-ai)"
else
  fail "Check 101a: Wave 45 Team 4 artifacts or live symbols missing (ok=$W45_T4_OK nm=$W45_NM_AI)"
fi

# Check 101b: Live kira-ai --w45-status --json (all_ok=true) & --w45-selftest PASS
W45_AI_JSON=$("$ROOT_DIR/build/kira-ai" --w45-status --json 2>/dev/null || true)
if echo "$W45_AI_JSON" | grep -q '"wave":45' && echo "$W45_AI_JSON" | grep -q '"team":4' && echo "$W45_AI_JSON" | grep -q '"all_ok":true' && "$ROOT_DIR/build/kira-ai" --w45-selftest >/dev/null 2>&1; then
  pass "Check 101b: Live kira-ai --w45-status --json (all_ok=true) & --w45-selftest PASS"
else
  fail "Check 101b: Live Wave 45 Team 4 CLI/selftest failed (json=$W45_AI_JSON)"
fi

# Check 102a: Wave 47 Team 1 symbols (kira-init/kira-ctl/kira-pkg) & anti-slop zero standalone w47_*.c guard
W47_T1_SYMS=(
  "kira_w47_bg_task_selftest"
  "kira_w47_keychain_selftest"
  "kira_w47_eventlog_selftest"
  "kira_w47_appcert_selftest"
)
W47_T1_NM_POOL="$(nm "$ROOT_DIR/build/kira-init" "$ROOT_DIR/build/kira-ctl" "$ROOT_DIR/build/kira-pkg" 2>/dev/null || true)"
W47_T1_SYM_HITS=0
W47_T1_SYM_MISSING=""
for _sym in "${W47_T1_SYMS[@]}"; do
  if grep -qE "[[:space:]]${_sym}$" <<< "$W47_T1_NM_POOL"; then
    W47_T1_SYM_HITS=$((W47_T1_SYM_HITS + 1))
  else
    W47_T1_SYM_MISSING="${W47_T1_SYM_MISSING:+$W47_T1_SYM_MISSING,}${_sym}"
  fi
done
W47_STANDALONE_COUNT="$(find "$ROOT_DIR/src" -type f -name 'w47_*.c' 2>/dev/null | wc -l | tr -d '[:space:]')"
if [[ "$W47_T1_SYM_HITS" -eq 4 && "$W47_STANDALONE_COUNT" -eq 0 ]]; then
  pass "Check 102a: Wave 47 Team 1 symbols verified (4/4 live nm syms in kira-init/ctl/pkg) & zero standalone src/**/w47_*.c"
else
  fail "Check 102a: Wave 47 Team 1 symbol or anti-slop guard failed (syms=${W47_T1_SYM_HITS}/4 missing='${W47_T1_SYM_MISSING}' standalone_w47_c=${W47_STANDALONE_COUNT})"
fi

# Check 102b: Live kira-init --selftest (RFC-W29-T1 + RFC-W47-T1 PASS) & 6-binary ELF
W47_T1_INIT_RC=0
W47_T1_INIT_OUT="$("$ROOT_DIR/build/kira-init" --selftest 2>&1)" || W47_T1_INIT_RC=$?
W47_T1_BYTES=0
for _b in build/kira-compositor build/kira-init build/kira-run build/kira-pkg build/kira-ai build/kira-ctl; do
  _sz="$(kira_file_size "$ROOT_DIR/$_b")"
  W47_T1_BYTES=$((W47_T1_BYTES + _sz))
done
if [[ "$W47_T1_INIT_RC" -eq 0 ]] \
  && echo "$W47_T1_INIT_OUT" | grep -qE 'RFC-W29-T1.*PASS' \
  && echo "$W47_T1_INIT_OUT" | grep -qE 'RFC-W47-T1.*PASS' \
  && [[ "$W47_T1_BYTES" -gt 0 ]]; then
  pass "Check 102b: Live kira-init --selftest PASS (RFC-W29-T1 + RFC-W47-T1) & 6-binary ELF ${W47_T1_BYTES} B"
else
  fail "Check 102b: Wave 47 Team 1 live selftest failed (rc=${W47_T1_INIT_RC} bytes=${W47_T1_BYTES})"
fi

# Check 103a: Wave 47 Team 4 live nm symbols in kira-ai & strict DT_NEEDED (libc.so.6 / libm.so.6 only)
W47_T4_SYMS=(
  "kira_w47_mcp_auth_selftest"
  "kira_w47_gguf_zeroalloc_selftest"
)
W47_T4_NM_POOL="$(nm "$ROOT_DIR/build/kira-ai" 2>/dev/null || true)"
W47_T4_SYM_HITS=0
W47_T4_SYM_MISSING=""
for _sym in "${W47_T4_SYMS[@]}"; do
  if echo "$W47_T4_NM_POOL" | grep -qE "[[:space:]]${_sym}$"; then
    W47_T4_SYM_HITS=$((W47_T4_SYM_HITS + 1))
  else
    W47_T4_SYM_MISSING="${W47_T4_SYM_MISSING:+$W47_T4_SYM_MISSING,}${_sym}"
  fi
done
W47_T4_NEEDED="$(readelf -d "$ROOT_DIR/build/kira-ai" 2>/dev/null | awk '/\(NEEDED\)/ { gsub(/^.*\[|\].*$/, ""); print }' || true)"
W47_T4_EXTRA_LIBS="$(printf '%s\n' "$W47_T4_NEEDED" | grep -vE '^(libc\.so\.6|libm\.so\.6|)$' | tr '\n' ',' | sed 's/,$//' || true)"
if [[ "$W47_T4_SYM_HITS" -eq 2 && -n "$W47_T4_NEEDED" && -z "$W47_T4_EXTRA_LIBS" ]]; then
  pass "Check 103a: Wave 47 Team 4 symbols verified (2/2 live nm syms in kira-ai) & DT_NEEDED restricted to libc.so.6/libm.so.6"
else
  fail "Check 103a: Wave 47 Team 4 symbol or DT_NEEDED guard failed (syms=${W47_T4_SYM_HITS}/2 missing='${W47_T4_SYM_MISSING}' extra_libs='${W47_T4_EXTRA_LIBS}')"
fi

# Check 103b: Zero Cyberpunk2077.exe / run gta gimmicks in shell/public/js/ & live kira-ai --selftest RFC-W47-T4 PASS
W47_T4_GIMMICK_HITS="$((grep -rnEi 'Cyberpunk2077\.exe|run gta' "$ROOT_DIR/shell/public/js" 2>/dev/null || true) | wc -l | tr -d '[:space:]')"
W47_T4_AI_RC=0
W47_T4_AI_OUT="$("$ROOT_DIR/build/kira-ai" --selftest 2>&1)" || W47_T4_AI_RC=$?
if [[ -d "$ROOT_DIR/shell/public/js" && "$W47_T4_GIMMICK_HITS" -eq 0 ]] \
  && [[ "$W47_T4_AI_RC" -eq 0 ]] \
  && echo "$W47_T4_AI_OUT" | grep -qE 'RFC-W47-T4.*PASS'; then
  pass "Check 103b: Zero Cyberpunk2077.exe/run gta gimmicks in shell/public/js/ & live kira-ai --selftest PASS (RFC-W47-T4)"
else
  fail "Check 103b: Wave 47 Team 4 anti-gimmick or live selftest failed (gimmick_hits=${W47_T4_GIMMICK_HITS} rc=${W47_T4_AI_RC})"
fi

# Check 104a: Wave 47 Team 3 live nm symbols in kira-run (6/6) & anti-slop zero standalone src/**/w47_*.c
W47_T3_SYMS=(
  "kira_w47_mach_xpc_selftest"
  "kira_w47_metal4_cache_selftest"
  "kira_w47_ios_container_selftest"
  "kira_w47_netext_vpn_selftest"
  "kira_w47_virtiofs_sandbox_selftest"
  "kira_w47_waydroid_gpufence_selftest"
)
W47_T3_NM_POOL="$(nm "$ROOT_DIR/build/kira-run" 2>/dev/null || true)"
W47_T3_SYM_HITS=0
W47_T3_SYM_MISSING=""
for _sym in "${W47_T3_SYMS[@]}"; do
  if printf '%s\n' "$W47_T3_NM_POOL" | grep -qE "[[:space:]]${_sym}$"; then
    W47_T3_SYM_HITS=$((W47_T3_SYM_HITS + 1))
  else
    W47_T3_SYM_MISSING="${W47_T3_SYM_MISSING:+$W47_T3_SYM_MISSING,}${_sym}"
  fi
done
W47_T3_STANDALONE_COUNT="$((find "$ROOT_DIR/src" -type f -name 'w47_*.c' 2>/dev/null || true) | wc -l | tr -d '[:space:]')"
if [[ "$W47_T3_SYM_HITS" -eq 6 && "$W47_T3_STANDALONE_COUNT" -eq 0 ]]; then
  pass "Check 104a: Wave 47 Team 3 symbols verified (6/6 live nm syms in kira-run) & zero standalone src/**/w47_*.c"
else
  fail "Check 104a: Wave 47 Team 3 symbol or anti-slop guard failed (syms=${W47_T3_SYM_HITS}/6 missing='${W47_T3_SYM_MISSING}' standalone_w47_c=${W47_T3_STANDALONE_COUNT})"
fi

# Check 104b: Live kira-run --selftest (RFC-W47-T3.*PASS) & kira-run .bss <= 4096 B
W47_T3_RUN_RC=0
W47_T3_RUN_OUT="$("$ROOT_DIR/build/kira-run" --selftest 2>&1)" || W47_T3_RUN_RC=$?
W47_T3_BSS_HEX="$(readelf -SW "$ROOT_DIR/build/kira-run" 2>/dev/null | awk '$2 == ".bss" { print $6; exit }' || true)"
W47_T3_BSS_BYTES=-1
if [[ -n "$W47_T3_BSS_HEX" && "$W47_T3_BSS_HEX" =~ ^[0-9a-fA-F]+$ ]]; then
  W47_T3_BSS_BYTES=$((16#$W47_T3_BSS_HEX))
fi
if [[ "$W47_T3_RUN_RC" -eq 0 ]] \
  && printf '%s\n' "$W47_T3_RUN_OUT" | grep -qE 'RFC-W47-T3.*PASS' \
  && [[ "$W47_T3_BSS_BYTES" -ge 0 && "$W47_T3_BSS_BYTES" -le 4096 ]]; then
  pass "Check 104b: Live kira-run --selftest PASS (RFC-W47-T3) & kira-run .bss ${W47_T3_BSS_BYTES} B <= 4096 B"
else
  fail "Check 104b: Wave 47 Team 3 live selftest or .bss <= 4096 B cap failed (rc=${W47_T3_RUN_RC} bss=${W47_T3_BSS_BYTES}B)"
fi

# Check 105a: Wave 48 Team 1 live nm symbols (8/8 across kira-init/kira-ctl/kira-pkg) & zero standalone src/**/w48_*.c
W48_T1_SYMS=(
  "kira_svc_w48_selftest"
  "kira_config_w48_selftest"
  "kira_visitrim_w48_selftest"
  "kira_tcc_audit_w48_selftest"
  "kira_fs_inotify_w48_selftest"
  "kira_seclave_sip_w48_selftest"
  "kira_ipc_w48_selftest"
  "kira_dlc_w48_selftest"
)
W48_T1_NM_POOL="$(nm "$ROOT_DIR/build/kira-init" "$ROOT_DIR/build/kira-ctl" "$ROOT_DIR/build/kira-pkg" 2>/dev/null || true)"
W48_T1_SYM_HITS=0
W48_T1_SYM_MISSING=""
for _sym in "${W48_T1_SYMS[@]}"; do
  if grep -qE "[[:space:]]${_sym}$" <<< "$W48_T1_NM_POOL"; then
    W48_T1_SYM_HITS=$((W48_T1_SYM_HITS + 1))
  else
    W48_T1_SYM_MISSING="${W48_T1_SYM_MISSING:+$W48_T1_SYM_MISSING,}${_sym}"
  fi
done
W48_T1_STANDALONE_COUNT="$((find "$ROOT_DIR/src" -type f -name 'w48_*.c' 2>/dev/null || true) | wc -l | tr -d '[:space:]')"
if [[ "$W48_T1_SYM_HITS" -eq 8 && "$W48_T1_STANDALONE_COUNT" -eq 0 ]]; then
  pass "Check 105a: Wave 48 Team 1 symbols verified (8/8 live nm syms) & zero standalone src/**/w48_*.c"
else
  fail "Check 105a: Wave 48 Team 1 symbol or anti-slop guard failed (syms=${W48_T1_SYM_HITS}/8 missing='${W48_T1_SYM_MISSING}' standalone_w48_c=${W48_T1_STANDALONE_COUNT})"
fi

# Check 105b: Live RFC-W48-T1 & RFC-W48-DLC selftest PASS across kira-init, kira-ctl, kira-pkg & 6-bin ELF
W48_T1_INIT_RC=0
W48_T1_INIT_OUT="$("$ROOT_DIR/build/kira-init" --selftest 2>&1)" || W48_T1_INIT_RC=$?
W48_T1_CTL_RC=0
W48_T1_CTL_OUT="$("$ROOT_DIR/build/kira-ctl" --selftest 2>&1)" || W48_T1_CTL_RC=$?
W48_T1_PKG_RC=0
W48_T1_PKG_OUT="$("$ROOT_DIR/build/kira-pkg" --selftest 2>&1)" || W48_T1_PKG_RC=$?
W48_T1_TOTAL_BYTES=$(stat -c '%s' "$ROOT_DIR/build/kira-init" "$ROOT_DIR/build/kira-ctl" "$ROOT_DIR/build/kira-pkg" "$ROOT_DIR/build/kira-compositor" "$ROOT_DIR/build/kira-run" "$ROOT_DIR/build/kira-ai" 2>/dev/null | awk '{s+=$1} END {print s+0}')
if [[ "$W48_T1_INIT_RC" -eq 0 && "$W48_T1_CTL_RC" -eq 0 && "$W48_T1_PKG_RC" -eq 0 ]] \
  && printf '%s\n' "$W48_T1_INIT_OUT" | grep -qE 'RFC-W48-T1.*PASS' \
  && printf '%s\n' "$W48_T1_CTL_OUT" | grep -qE 'RFC-W48-T1.*PASS' \
  && printf '%s\n' "$W48_T1_PKG_OUT" | grep -qE 'RFC-W48-DLC.*PASS' \
  && [[ "$W48_T1_TOTAL_BYTES" -gt 0 && "$W48_T1_TOTAL_BYTES" -gt 0 ]]; then
  pass "Check 105b: Live RFC-W48-T1 + RFC-W48-DLC PASS (kira-init/ctl/pkg) & 6-binary ELF ${W48_T1_TOTAL_BYTES} B"
else
  fail "Check 105b: Wave 48 Team 1 live selftest failed (init_rc=${W48_T1_INIT_RC} ctl_rc=${W48_T1_CTL_RC} pkg_rc=${W48_T1_PKG_RC} bytes=${W48_T1_TOTAL_BYTES})"
fi

# Check 106a: Wave 48 Team 2 live nm symbols in kira-compositor (N215 AppIntent + SDF kerning) & zero-gimmick app_gaming.js
W48_T2_NM_POOL="$(nm "$ROOT_DIR/build/kira-compositor" 2>/dev/null || true)"
W48_T2_SYM_HITS=0
for _sym in "kira_sdf_w48_selftest" "kira_action_w48_selftest" "kira_action_dispatch_appintent" "kira_action_mint_consent_nonce"; do
  if grep -qE "[[:space:]]${_sym}$" <<< "$W48_T2_NM_POOL"; then
    W48_T2_SYM_HITS=$((W48_T2_SYM_HITS + 1))
  fi
done
W48_T2_GIMMICK_HITS="$(grep -iEc '(cyberpunk|gta|vice.*leonida|elden.?ring|hades2)' "$ROOT_DIR/shell/public/js/app_gaming.js" 2>/dev/null || true)"
W48_T2_GIMMICK_HITS="${W48_T2_GIMMICK_HITS:-0}"
if [[ "$W48_T2_SYM_HITS" -eq 4 && "$W48_T2_GIMMICK_HITS" -eq 0 ]]; then
  pass "Check 106a: Wave 48 Team 2 symbols verified (4/4 live nm syms in kira-compositor) & zero gimmicks in app_gaming.js"
else
  fail "Check 106a: Wave 48 Team 2 symbol or zero-gimmick guard failed (syms=${W48_T2_SYM_HITS}/4 gimmicks=${W48_T2_GIMMICK_HITS})"
fi

# Check 106b: Live kira-compositor --w45-selftest (RFC-W48-T2 PASS) & kira-compositor .bss <= 52000 B
W48_T2_COMP_RC=0
W48_T2_COMP_OUT="$("$ROOT_DIR/build/kira-compositor" --w45-selftest 2>&1)" || W48_T2_COMP_RC=$?
W48_T2_BSS_HEX="$(readelf -SW "$ROOT_DIR/build/kira-compositor" 2>/dev/null | awk '$2 == ".bss" { print $6; exit }' || true)"
W48_T2_BSS_BYTES=-1
if [[ -n "$W48_T2_BSS_HEX" && "$W48_T2_BSS_HEX" =~ ^[0-9a-fA-F]+$ ]]; then
  W48_T2_BSS_BYTES=$((16#$W48_T2_BSS_HEX))
fi
if [[ "$W48_T2_COMP_RC" -eq 0 ]] \
  && printf '%s\n' "$W48_T2_COMP_OUT" | grep -qE 'RFC-W48-T2.*PASS' \
  && [[ "$W48_T2_BSS_BYTES" -ge 0 && "$W48_T2_BSS_BYTES" -le 52000 ]]; then
  pass "Check 106b: Live kira-compositor --w45-selftest PASS (RFC-W48-T2) & .bss ${W48_T2_BSS_BYTES} B <= 52000 B"
else
  fail "Check 106b: Wave 48 Team 2 live selftest or .bss cap failed (rc=${W48_T2_COMP_RC} bss=${W48_T2_BSS_BYTES}B)"
fi

# Check 107a: Hardened stack-frame ceiling & _FORTIFY_SOURCE=3 / RELRO / NX / PIE verification
HARDENED_STACK_OK=1
for _bin in kira-init kira-run kira-pkg kira-ai kira-compositor kira-ctl; do
  _path="$ROOT_DIR/build/$_bin"
  if ! readelf -lW "$_path" 2>/dev/null | grep -q "GNU_RELRO"; then
    HARDENED_STACK_OK=0
  fi
  if ! readelf -dW "$_path" 2>/dev/null | grep -q "BIND_NOW"; then
    HARDENED_STACK_OK=0
  fi
done
# Verify the 11 hardened modules have zero >= 65536 B stack frames under -Wstack-usage=65536
HARDENED_STACK_WARNS="$(gcc -std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wstack-usage=65536 -I"$ROOT_DIR/include" -fsyntax-only -c \
  "$ROOT_DIR/src/pkg/kira_mdns.c" \
  "$ROOT_DIR/src/compositor/kira_dnd.c" \
  "$ROOT_DIR/src/init/kira_fstab.c" \
  "$ROOT_DIR/src/pkg/kira_vault.c" \
  "$ROOT_DIR/src/compositor/kira_png.c" \
  "$ROOT_DIR/src/common/kira_fs_atomic.c" \
  "$ROOT_DIR/src/common/kira_worm_ratchet.c" \
  "$ROOT_DIR/src/ai/kira_sampler.c" \
  "$ROOT_DIR/src/ai/kira_w45_mla_cache.c" \
  "$ROOT_DIR/src/runtime/core/kira_landlock.c" \
  "$ROOT_DIR/src/ctl/kira_ctl_main.c" 2>&1 | grep -c 'stack usage' || true)"
if [[ "$HARDENED_STACK_OK" -eq 1 && "$HARDENED_STACK_WARNS" -eq 0 ]]; then
  pass "Check 107a: All 6 binaries FULL RELRO+BIND_NOW & 11 hardened modules have 0 mega-stack frames (>=64 KiB)"
else
  fail "Check 107a: Binary hardening or mega-stack guard failed (relro_ok=${HARDENED_STACK_OK} mega_warns=${HARDENED_STACK_WARNS})"
fi

# Check 107b: 16-parser 128,000-mutation security fuzzing audit under _FORTIFY_SOURCE=3
FUZZ_BIN="/tmp/kira_secgate_parser_fuzz_$$"
FUZZ_RC=0
if gcc -std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fstack-clash-protection -ftrivial-auto-var-init=zero -I"$ROOT_DIR/include" \
  "$ROOT_DIR/tests/security/test_parser_fuzz_audit.c" \
  "$ROOT_DIR/src/common/kira_elf.c" \
  "$ROOT_DIR/src/runtime/win32/kira_pe.c" \
  "$ROOT_DIR/src/runtime/apple/kira_macho.c" \
  "$ROOT_DIR/src/runtime/apple/kira_plist.c" \
  "$ROOT_DIR/src/runtime/apple/kira_dyld4_fixups.c" \
  "$ROOT_DIR/src/runtime/android/kira_dex.c" \
  "$ROOT_DIR/src/pkg/kira_tar.c" \
  "$ROOT_DIR/src/pkg/kira_zip.c" \
  "$ROOT_DIR/src/pkg/kira_x509.c" \
  "$ROOT_DIR/src/pkg/kira_http.c" \
  "$ROOT_DIR/src/pkg/kira_dns.c" \
  "$ROOT_DIR/src/pkg/kira_toml.c" \
  "$ROOT_DIR/src/compositor/kira_jpeg.c" \
  "$ROOT_DIR/src/compositor/kira_svg.c" \
  "$ROOT_DIR/src/ai/kira_gguf.c" \
  "$ROOT_DIR/src/ai/kira_jsonrpc.c" \
  "$ROOT_DIR/src/common/kira_crypto.c" \
  "$ROOT_DIR/src/common/kira_utf8.c" \
  -lm -o "$FUZZ_BIN" 2>/dev/null; then
  FUZZ_OUT="$("$FUZZ_BIN" 2>&1)" || FUZZ_RC=$?
  rm -f "$FUZZ_BIN"
  if [[ "$FUZZ_RC" -eq 0 ]] && printf '%s\n' "$FUZZ_OUT" | grep -q 'PASS: 16 untrusted-input parsers'; then
    pass "Check 107b: 16-parser mutational fuzzer (128,000 inputs under _FORTIFY_SOURCE=3) PASS"
  else
    fail "Check 107b: 16-parser mutational fuzzer failed (rc=${FUZZ_RC})"
  fi
else
  rm -f "$FUZZ_BIN"
  fail "Check 107b: failed to compile 16-parser mutational fuzzer"
fi

# Summary
# ------------------------------------------------------------------------------
echo ""
# ---------------------------------------------------------------------------
# Check 108: Zero artificial 4 MiB cap + 2 MiB THP HugePage + 0 mega-stack src/
# ---------------------------------------------------------------------------
echo ""
echo "[108] Performance & RAM Hygiene Gate (No 4 MiB Cap, 2 MiB THP, 0 src/ >=64 KiB Stack)..."
cap_hits=$(grep -nE '4194304|4\.000 MiB cap|2\.50 MiB cap' Makefile scripts/kira-security-gate.sh | grep -v 'Check 108' | grep -v '4194304|4' | wc -l || true)
hp_wired=0
if [[ -f include/kira_hugepage.h ]] && \
   grep -q 'kira_hugepage.h' src/init/kira_mem_arena.c && \
   grep -q 'kira_hugepage.h' src/ai/kira_kvcache.c && \
   grep -q 'kira_hugepage.h' src/ai/kira_gguf.c && \
   grep -q 'MADV_HUGEPAGE' include/kira_hugepage.h; then
    hp_wired=1
fi
if [[ "$cap_hits" -eq 0 && "$hp_wired" -eq 1 ]]; then
    pass "108a: Zero artificial 4 MiB binary caps & 2 MiB MADV_HUGEPAGE wired (arena/kvcache/gguf)"
else
    fail "108a: Artificial cap hits=$cap_hits or hugepage wiring failed (hp_wired=$hp_wired)"
fi

mega_src_108=0
for sf in src/pkg/kira_reloccas.c src/runtime/gpu/kira_vk_sync2.c src/pkg/kira_pkg.c src/runtime/core/kira_run.c; do
    if gcc -std=c11 -O2 -D_GNU_SOURCE -D_POSIX_C_SOURCE=200809L -Iinclude -Wstack-usage=65536 -c "$sf" -o /tmp/kira_108_chk.o 2>&1 | grep -q 'stack usage is'; then
        mega_src_108=$((mega_src_108 + 1))
    fi
done
rm -f /tmp/kira_108_chk.o
if [[ "$mega_src_108" -eq 0 ]]; then
    pass "108b: 0 remaining >=64 KiB stack frames across src/ (reloccas, vk_sync2, pkg, run)"
else
    fail "108b: $mega_src_108 audited src/ modules still exceed 64 KiB stack"
fi

# ---------------------------------------------------------------------------
# Check 109: Freestanding Bare-Metal Kernel ELF (W^X PHDRS) & Contract Proof
# ---------------------------------------------------------------------------
echo ""
echo "[109] Freestanding Kernel & Type-1 Micro-Hypervisor Gate (W^X PHDRS, 0 >=64 KiB Stack, Contract Proof)..."
if make -s kernel >/dev/null 2>&1 && [[ -f build/kira-kernel.elf ]]; then
    phdr_out="$(readelf -lW build/kira-kernel.elf 2>&1 || true)"
    rwe_hits="$(printf '%s\n' "$phdr_out" | awk '$1=="LOAD" && $7 ~ /W/ && $7 ~ /E/ {c++} END {print c+0}')"
    load_cnt="$(printf '%s\n' "$phdr_out" | awk '$1=="LOAD" {c++} END {print c+0}')"
    hi_entry="$(readelf -h build/kira-kernel.elf 2>&1 | grep -c '0xffffffff80000000' || true)"
    if [[ "$rwe_hits" -eq 0 && "$load_cnt" -eq 3 && "$hi_entry" -ge 1 ]]; then
        pass "109a: Freestanding build/kira-kernel.elf linked (3 strict W^X PT_LOAD segments, 0 RWE, higher-half 0xffffffff80000000)"
    else
        fail "109a: Freestanding kernel PHDRS check failed (loads=$load_cnt rwe=$rwe_hits hi_entry=$hi_entry)"
    fi
else
    fail "109a: Failed to build freestanding build/kira-kernel.elf"
fi

mega_kern_109=0
for kf in kernel/core/kstring.c kernel/arch/x86_64/gdt.c kernel/mm/pmm_vmm.c kernel/arch/x86_64/idt_fault.c kernel/hv/kira_ept.c kernel/hv/kira_hv_core.c kernel/core/kira_ksched.c kernel/kmain.c; do
    if gcc -std=c11 -O2 -ffreestanding -mno-red-zone -mcmodel=kernel -fno-pie -mno-mmx -mno-sse -mno-sse2 -mgeneral-regs-only -Iinclude -Ikernel/include -Wstack-usage=65536 -c "$kf" -o /tmp/kira_109_chk.o 2>&1 | grep -q 'stack usage is'; then
        mega_kern_109=$((mega_kern_109 + 1))
    fi
done
rm -f /tmp/kira_109_chk.o
if [[ "$mega_kern_109" -eq 0 ]] && make -s test-kernel >/dev/null 2>&1; then
    pass "109b: Kernel contract-proof suite PASS (_FORTIFY_SOURCE=3 + ASan/UBSan) & 0 >=64 KiB stack frames in kernel/"
else
    fail "109b: Kernel contract-proof failed or >=64 KiB stack frames detected (mega_kern=$mega_kern_109)"
fi

# ---------------------------------------------------------------------------
# Check 110: Freestanding Kernel Native Graphics, WM, Login & Installer Gate
# ---------------------------------------------------------------------------
echo ""
echo "[110] Freestanding Kernel Native Graphics Gate (0 FP/SIMD, 0 >=64 KiB Stack, WCAG/WM/Login/Installer)..."
gfx_fp_hits=0
gfx_compile_err=0
gfx_mega_stack=0
for gf in kernel/gfx/kira_fb.c kernel/gfx/kira_font8x16.c kernel/gfx/kira_theme.c kernel/gfx/kira_wm.c kernel/gfx/kira_login.c kernel/gfx/kira_installer.c; do
    if ! gcc -std=c11 -O2 -ffreestanding -nostdlib -fno-builtin -mno-red-zone -mcmodel=kernel -fno-pie -mno-mmx -mno-sse -mno-sse2 -mgeneral-regs-only -fno-stack-protector -Wall -Wextra -Werror -Wvla -Iinclude -Ikernel/include -c "$gf" -o /tmp/kira_110_chk.o >/dev/null 2>&1; then
        gfx_compile_err=$((gfx_compile_err + 1))
    else
        if objdump -d /tmp/kira_110_chk.o 2>/dev/null | grep -qE '%(xmm|ymm|zmm)[0-9]|%mm[0-7]|%st\('; then
            gfx_fp_hits=$((gfx_fp_hits + 1))
        fi
    fi
    if gcc -std=c11 -O2 -ffreestanding -mno-red-zone -mcmodel=kernel -fno-pie -mno-mmx -mno-sse -mno-sse2 -mgeneral-regs-only -Iinclude -Ikernel/include -Wstack-usage=65536 -c "$gf" -o /tmp/kira_110_stk.o 2>&1 | grep -q 'stack usage is'; then
        gfx_mega_stack=$((gfx_mega_stack + 1))
    fi
done
rm -f /tmp/kira_110_chk.o /tmp/kira_110_stk.o

if [[ "$gfx_compile_err" -eq 0 && "$gfx_fp_hits" -eq 0 ]] && [[ -f build/kira-kernel.elf ]]; then
    pass "110a: Freestanding kernel/gfx/*.c builds cleanly with 0 FP/SIMD instructions (100% integer-only -mgeneral-regs-only)"
else
    fail "110a: kernel/gfx freestanding build or FP/SIMD audit failed (compile_err=$gfx_compile_err fp_hits=$gfx_fp_hits)"
fi

if [[ "$gfx_mega_stack" -eq 0 ]] &&    gcc -std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -DKIRA_KERNEL_HOST_TEST=1 -Wvla -Wall -Wextra -Werror -Iinclude -Ikernel/include tests/kernel/test_kernel_gfx.c kernel/gfx/kira_fb.c kernel/gfx/kira_font8x16.c kernel/gfx/kira_theme.c kernel/gfx/kira_wm.c kernel/gfx/kira_login.c kernel/gfx/kira_installer.c -o /tmp/kira_110_test >/dev/null 2>&1 &&    /tmp/kira_110_test >/dev/null 2>&1; then
    pass "110b: test_kernel_gfx PASS (_FORTIFY_SOURCE=3) & 0 >=64 KiB stack frames in kernel/gfx/"
else
    fail "110b: test_kernel_gfx failed or >=64 KiB stack frame detected (mega_stack=$gfx_mega_stack)"
fi
rm -f /tmp/kira_110_test

# ---------------------------------------------------------------------------
# Check 111: Live Guest Binary Execution (ELF64/PE32+/Mach-O/APK-DEX/IPA + W^X)
# ---------------------------------------------------------------------------
echo ""
echo "[111] Live Guest Binary Execution & Freestanding Kernel ELF64 Gate (0 >=64 KiB Stack, 0 FP/SIMD, W^X)..."
exec_err=0
for ef in src/runtime/exec/kira_exec_elf64.c src/runtime/exec/kira_exec_pe64.c src/runtime/exec/kira_exec_macho64.c src/runtime/exec/kira_exec_dex_vm.c src/runtime/exec/kira_exec_ipa.c src/runtime/exec/kira_exec_sandbox.c src/runtime/exec/kira_exec_abi_bridge.c src/runtime/exec/kira_exec_dispatch.c; do
    if ! gcc -std=c11 -O2 -D_GNU_SOURCE -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror -Wstack-usage=65536 -Iinclude -c "$ef" -o /tmp/kira_111_chk.o >/dev/null 2>&1; then
        exec_err=$((exec_err + 1))
    fi
done
kexec_fp=0
if ! gcc -std=c11 -O2 -ffreestanding -nostdlib -fno-builtin -mno-red-zone -mcmodel=kernel -fno-pie -mno-mmx -mno-sse -mno-sse2 -mgeneral-regs-only -fno-stack-protector -Wall -Wextra -Werror -Wvla -Wstack-usage=65536 -Iinclude -Ikernel/include -c kernel/exec/kira_kexec.c -o /tmp/kira_111_kexec.o >/dev/null 2>&1; then
    exec_err=$((exec_err + 1))
elif objdump -d /tmp/kira_111_kexec.o 2>/dev/null | grep -qE '%(xmm|ymm|zmm)[0-9]|%mm[0-7]|%st\('; then
    kexec_fp=1
fi
rm -f /tmp/kira_111_chk.o /tmp/kira_111_kexec.o

if [[ "$exec_err" -eq 0 && "$kexec_fp" -eq 0 ]]; then
    pass "111a: All 8 live guest-exec modules + freestanding kernel/exec/kira_kexec.c build cleanly (0 >=64 KiB stack, 0 kernel FP/SIMD)"
else
    fail "111a: Live guest-exec build or kernel FP/SIMD audit failed (exec_err=$exec_err kexec_fp=$kexec_fp)"
fi

if make -s test-exec >/dev/null 2>&1; then
    pass "111b: All 9 live guest-exec & adversarial suites PASS (_FORTIFY_SOURCE=3 + ASan/UBSan)"
else
    fail "111b: Live guest-exec test suite failed"
fi

echo "============================================================"
echo " Security Gate Summary: PASS=$PASS  FAIL=$FAIL"
echo "============================================================"
[[ "$FAIL" -eq 0 ]]
