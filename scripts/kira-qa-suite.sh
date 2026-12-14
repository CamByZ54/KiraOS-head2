#!/usr/bin/env bash
set -u
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR" || exit 1

QA_TMP="$(mktemp -d "${TMPDIR:-/tmp}/kira_qa_XXXXXX")"
mkdir -p "$ROOT_DIR/build"

# Bounded worker pool concurrency: honor KIRA_QA_JOBS, else min(nproc, 8).
if [ -z "${KIRA_QA_JOBS:-}" ]; then
    _nproc="$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)"
    if [ "$_nproc" -gt 8 ]; then
        KIRA_QA_JOBS=8
    elif [ "$_nproc" -lt 1 ]; then
        KIRA_QA_JOBS=1
    else
        KIRA_QA_JOBS="$_nproc"
    fi
fi
case "$KIRA_QA_JOBS" in
    ''|*[!0-9]*) KIRA_QA_JOBS=1 ;;
esac
[ "$KIRA_QA_JOBS" -lt 1 ] && KIRA_QA_JOBS=1

# Per-test execution watchdog (seconds).
KIRA_QA_TIMEOUT="${KIRA_QA_TIMEOUT:-30}"
case "$KIRA_QA_TIMEOUT" in
    ''|*[!0-9]*) KIRA_QA_TIMEOUT=30 ;;
esac
[ "$KIRA_QA_TIMEOUT" -lt 1 ] && KIRA_QA_TIMEOUT=30

QA_ABORTED=0
CHILD_PIDS=()

kill_children() {
    local pid jpid
    if [ "${#CHILD_PIDS[@]}" -gt 0 ]; then
        for pid in "${CHILD_PIDS[@]}"; do
            [ -n "$pid" ] || continue
            if kill -0 "$pid" 2>/dev/null; then
                pkill -TERM -P "$pid" 2>/dev/null || true
                kill -TERM "$pid" 2>/dev/null || true
            fi
        done
    fi
    for jpid in $(jobs -p 2>/dev/null || true); do
        pkill -TERM -P "$jpid" 2>/dev/null || true
        kill -TERM "$jpid" 2>/dev/null || true
    done
    # Wait for all child processes to terminate before removing $QA_TMP.
    wait 2>/dev/null || true
    CHILD_PIDS=()
}

cleanup_qa() {
    local rc=$?
    trap - EXIT INT TERM
    kill_children
    if [ -n "${QA_TMP:-}" ] && [ -d "$QA_TMP" ]; then
        rm -rf "$QA_TMP"
    fi
    exit "$rc"
}

on_signal() {
    local sig="$1"
    local code=143
    [ "$sig" = "INT" ] && code=130
    QA_ABORTED=1
    trap - EXIT INT TERM
    kill_children
    if [ -n "${QA_TMP:-}" ] && [ -d "$QA_TMP" ]; then
        rm -rf "$QA_TMP"
    fi
    exit "$code"
}

trap cleanup_qa EXIT
trap 'on_signal INT' INT
trap 'on_signal TERM' TERM

PASS=0
FAIL=0
SKIP=0
CHECK_IDX=0
ROWS=()

run_check() {
    local name="$1"
    shift
    local idx="$CHECK_IDX"
    CHECK_IDX=$((CHECK_IDX + 1))
    local log="$QA_TMP/check_${idx}.log"
    local t0 t1 dur rc
    t0=$(date +%s%3N)
    if "$@" >"$log" 2>&1; then
        t1=$(date +%s%3N)
        dur=$((t1 - t0))
        PASS=$((PASS + 1))
        ROWS+=("$(printf " %-38s | PASS   | %-10s | exit 0" "$name" "${dur}ms")")
    else
        rc=$?
        t1=$(date +%s%3N)
        dur=$((t1 - t0))
        FAIL=$((FAIL + 1))
        ROWS+=("$(printf " %-38s | FAIL   | %-10s | exit %d" "$name" "${dur}ms" "$rc")")
        echo "  [FAIL] $name (exit $rc)"
        [ -f "$log" ] && sed 's/^/    | /' "$log"
    fi
}

echo "KiraOS v0.1.0-alpha QA Harness — Workspace: $ROOT_DIR (jobs=$KIRA_QA_JOBS, timeout=${KIRA_QA_TIMEOUT}s)"
run_check "bash -n scripts/kira-build-iso.sh" bash -n "$ROOT_DIR/scripts/kira-build-iso.sh"
run_check "bash -n scripts/kira-install.sh" bash -n "$ROOT_DIR/scripts/kira-install.sh"
run_check "bash -n scripts/kira-bench.sh" bash -n "$ROOT_DIR/scripts/kira-bench.sh"
run_check "bash -n scripts/kira-live-demo.sh" bash -n "$ROOT_DIR/scripts/kira-live-demo.sh"
run_check "bash -n scripts/kira-release-pack.sh" bash -n "$ROOT_DIR/scripts/kira-release-pack.sh"
run_check "bash -n scripts/kira-rootfs-bundle.sh" bash -n "$ROOT_DIR/scripts/kira-rootfs-bundle.sh"
run_check "bash -n scripts/kira-wine-prefix.sh" bash -n "$ROOT_DIR/scripts/kira-wine-prefix.sh"
run_check "bash -n scripts/kira-qemu-boot.sh" bash -n "$ROOT_DIR/scripts/kira-qemu-boot.sh"
run_check "bash -n scripts/kira-core-daemon-demo.sh" bash -n "$ROOT_DIR/scripts/kira-core-daemon-demo.sh"
run_check "bash -n scripts/kira-supervisor-live-demo.sh" bash -n "$ROOT_DIR/scripts/kira-supervisor-live-demo.sh"
run_check "bash -n scripts/kira-proton-launch.sh" bash -n "$ROOT_DIR/scripts/kira-proton-launch.sh"
run_check "bash -n scripts/kira-waydroid-bridge.sh" bash -n "$ROOT_DIR/scripts/kira-waydroid-bridge.sh"
run_check "bash -n scripts/kira-pwa-launch.sh" bash -n "$ROOT_DIR/scripts/kira-pwa-launch.sh"
run_check "bash -n scripts/kira-initramfs-stage.sh" bash -n "$ROOT_DIR/scripts/kira-initramfs-stage.sh"
run_check "bash -n scripts/kira-apk-inspect.sh" bash -n "$ROOT_DIR/scripts/kira-apk-inspect.sh"
run_check "bash -n scripts/kira-shader-cache.sh" bash -n "$ROOT_DIR/scripts/kira-shader-cache.sh"
run_check "bash -n scripts/kira-shell-screenshot.sh" bash -n "$ROOT_DIR/scripts/kira-shell-screenshot.sh"
run_check "bash -n scripts/kira-security-gate.sh" bash -n "$ROOT_DIR/scripts/kira-security-gate.sh"
run_check "bash -n scripts/kira-qa-suite.sh" bash -n "$ROOT_DIR/scripts/kira-qa-suite.sh"
run_check "scripts/kira-security-gate.sh" bash "$ROOT_DIR/scripts/kira-security-gate.sh"
run_check "node --check kira-shell JS" bash -c 'set -e; NODE_BIN="$(command -v node || echo /home/spark/toolchain/tools/node/bin/node)"; for f in "$1/shell/server/kira_bridge.mjs" "$1/scripts/kira-shell-capture.mjs" "$1"/shell/public/js/*.js; do "$NODE_BIN" --check "$f"; done' _ "$ROOT_DIR"
run_check "scripts/kira-install.sh --dry-run" bash "$ROOT_DIR/scripts/kira-install.sh" --dry-run
run_check "make test" make -C "$ROOT_DIR" test

declare -A KIRA_SRC_MAP=()
while IFS= read -r _sp; do
    KIRA_SRC_MAP["$(basename "$_sp")"]="$_sp"
done < <(find "$ROOT_DIR/src" -type f -name '*.c')

run_parallel_test() {
    local idx="$1"
    local name="$2"
    local cmd="$3"
    local log="$QA_TMP/test_${idx}.log"
    local meta="$QA_TMP/test_${idx}.meta"
    local t0 t1 dur rc status
    t0=$(date +%s%3N)
    if timeout --kill-after=5 "$KIRA_QA_TIMEOUT" bash -c "$cmd" >"$log" 2>&1; then
        rc=0
        status="PASS"
    else
        rc=$?
        status="FAIL"
    fi
    t1=$(date +%s%3N)
    dur=$((t1 - t0))
    printf '%s\t%s\t%s\t%s\n' "$status" "$dur" "$rc" "$name" >"$meta"
}

prune_children() {
    local alive=()
    local pid
    if [ "${#CHILD_PIDS[@]}" -gt 0 ]; then
        for pid in "${CHILD_PIDS[@]}"; do
            if kill -0 "$pid" 2>/dev/null; then
                alive+=("$pid")
            fi
        done
    fi
    CHILD_PIDS=("${alive[@]}")
}

wait_for_slot() {
    while [ "${#CHILD_PIDS[@]}" -ge "$KIRA_QA_JOBS" ]; do
        wait -n 2>/dev/null || true
        prune_children
    done
}

TEST_NAMES=()
TEST_CMDS=()
TEST_COUNT=0

for t in "$ROOT_DIR"/tests/*/test_*.c "$ROOT_DIR"/tests/test_*.c; do
    [ -f "$t" ] || continue
    idx="$TEST_COUNT"
    base="$(basename "$t" .c)"
    mod="${base#test_}"
    src="${KIRA_SRC_MAP["kira_${mod}.c"]:-}"
    bin="$QA_TMP/test_${idx}.bin"
    name="unit:tests/${base}.c"
    cmd=""

    if [ -f "$src" ]; then
        extra_srcs=""
        if [[ "$base" == "test_drm_atomic_ioctl" ]]; then
            extra_srcs="'$ROOT_DIR/src/compositor/kira_drm_atomic.c' '$ROOT_DIR/src/compositor/kira_wayland_frac.c'"
        elif [[ "$base" == "test_dlc" ]]; then
            extra_srcs="'$ROOT_DIR/src/common/kira_crypto.c' '$ROOT_DIR/src/common/kira_ed25519.c'"
        elif [[ "$base" == "test_compat_capsule" ]]; then
            extra_srcs="'$ROOT_DIR/src/common/kira_crypto.c' '$ROOT_DIR/src/common/kira_ed25519.c'"
        elif [[ "$base" == "test_empop" ]]; then
            extra_srcs="'$ROOT_DIR/src/common/kira_crypto.c' '$ROOT_DIR/src/common/kira_ed25519.c'"
        elif [[ "$base" == "test_ambient_drop" ]]; then
            extra_srcs="'$ROOT_DIR/src/common/kira_crypto.c'"
        elif [[ "$base" == "test_blur" ]]; then
            extra_srcs="'$ROOT_DIR/src/common/kira_thermal_router.c'"
        elif [[ "$base" == "test_fastpath_bi" ]]; then
            extra_srcs="'$ROOT_DIR/src/common/kira_nls.c'"
        elif [[ "$base" == "test_quant_iq4" ]]; then
            extra_srcs="'$ROOT_DIR/src/ai/kira_quant_q4k.c'"
        elif [[ "$base" == "test_tripwire" ]]; then
            extra_srcs="'$ROOT_DIR/src/ai/kira_rag_index.c'"
        elif [[ "$base" == "test_ifc" ]]; then
            extra_srcs="'$ROOT_DIR/src/common/kira_ambient_drop.c' '$ROOT_DIR/src/common/kira_crypto.c'"
        elif [[ "$base" == "test_quorum_probe" || "$base" == "test_lease_seal" || "$base" == "test_mglru_psi" || "$base" == "test_worm_ratchet" || "$base" == "test_skill_cfi" || "$base" == "test_lora_mux" ]]; then
            extra_srcs="'$ROOT_DIR/src/common/kira_crypto.c'"
        elif [[ "$base" == "test_undo_wal" ]]; then
            extra_srcs="'$ROOT_DIR/src/common/kira_ambient_drop.c' '$ROOT_DIR/src/common/kira_crypto.c'"
        elif [[ "$base" == "test_gguf" ]]; then
            extra_srcs="'$ROOT_DIR/src/common/kira_utf8.c'"
        elif [[ "$base" == "test_chat_ui" ]]; then
            extra_srcs="'$ROOT_DIR/src/ai/kira_md.c' '$ROOT_DIR/src/common/kira_utf8.c'"
        elif [[ "$base" == "test_reloccas" ]]; then
            extra_srcs="'$ROOT_DIR/src/pkg/kira_lz4.c' '$ROOT_DIR/src/common/kira_crypto.c'"
        elif [[ "$base" == "test_wayland_screencopy" ]]; then
            extra_srcs="'$ROOT_DIR/src/common/kira_crypto.c' '$ROOT_DIR/src/compositor/kira_wl_fifo_lock.c'"
        elif [[ "$base" == "test_barge_ux" ]]; then
            extra_srcs="'$ROOT_DIR/src/common/kira_crypto.c'"
        elif [[ "$base" == "test_prov_gate" ]]; then
            extra_srcs="'$ROOT_DIR/src/common/kira_crypto.c' '$ROOT_DIR/src/common/kira_ed25519.c'"
        elif [[ "$base" == "test_miniboot" || "$base" == "test_mach_cap" ]]; then
            extra_srcs="'$ROOT_DIR/src/common/kira_crypto.c'"
        elif [[ "$base" == "test_cancelq" ]]; then
            extra_srcs="'$ROOT_DIR/src/common/kira_rundown.c'"
        elif [[ "$base" == "test_argbuf_vk" ]]; then
            extra_srcs="'$ROOT_DIR/src/runtime/apple/kira_metal_vk.c' '$ROOT_DIR/src/runtime/gpu/kira_vk_sync2.c'"
        fi
        cmd="cd '$ROOT_DIR' && gcc -std=c11 -O2 -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$src' $extra_srcs '$t' -lm -o '$bin' && '$bin'"
    elif [[ "$base" == "test_tpm2_pcr11" ]]; then
        cmd="cd '$ROOT_DIR' && gcc -std=c11 -O2 -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$ROOT_DIR/src/common/kira_tpm2.c' '$t' -lm -o '$bin' && '$bin'"
    elif [[ "$base" == "test_kira_ipc_quota" ]]; then
        cmd="cd '$ROOT_DIR' && gcc -std=c11 -O2 -Wall -Wextra -Werror -D_GNU_SOURCE -I'$ROOT_DIR/include' '$ROOT_DIR/src/common/kira_ipc.c' '$t' -lm -o '$bin' && '$bin'"
    elif [[ "$base" == "test_txpkg_w29_audit" ]]; then
        cmd="cd '$ROOT_DIR' && gcc -std=c11 -O2 -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$ROOT_DIR/src/pkg/kira_txpkg.c' '$ROOT_DIR/src/pkg/kira_reloccas.c' '$ROOT_DIR/src/common/kira_crypto.c' '$ROOT_DIR/src/common/kira_ed25519.c' '$ROOT_DIR/src/pkg/kira_lz4.c' '$ROOT_DIR/src/pkg/kira_delta.c' '$ROOT_DIR/src/common/kira_fs_atomic.c' '$t' -lm -o '$bin' && '$bin'"
    elif [[ "$base" == "test_w29_t2" ]]; then
        cmd="cd '$ROOT_DIR' && gcc -std=c11 -O2 -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$ROOT_DIR/src/compositor/kira_scanout_ark.c' '$ROOT_DIR/src/compositor/kira_ai_shell_gate.c' '$ROOT_DIR/src/compositor/kira_wl_fifo_lock.c' '$ROOT_DIR/src/compositor/kira_clipboard_mime.c' '$ROOT_DIR/src/common/kira_ambient_drop.c' '$ROOT_DIR/src/common/kira_crypto.c' '$t' -lm -o '$bin' && '$bin'"
    elif [[ "$base" == "test_w29_t3" ]]; then
        cmd="cd '$ROOT_DIR' && gcc -std=c11 -O2 -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$ROOT_DIR/src/runtime/android/kira_waydroid.c' '$ROOT_DIR/src/compositor/kira_wayland_seat.c' '$ROOT_DIR/src/runtime/win32/kira_gaming.c' '$t' -lm -o '$bin' && '$bin'"
    elif [[ "$base" == "test_w29_t4" ]]; then
        cmd="cd '$ROOT_DIR' && gcc -std=c11 -O2 -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$ROOT_DIR/src/ai/kira_gguf.c' '$ROOT_DIR/src/common/kira_utf8.c' '$ROOT_DIR/src/ai/kira_loop_breaker.c' '$ROOT_DIR/src/ai/kira_ifc.c' '$ROOT_DIR/src/ai/kira_quant_iq4.c' '$ROOT_DIR/src/ai/kira_quant_q4k.c' '$ROOT_DIR/src/ai/kira_undo_wal.c' '$ROOT_DIR/src/common/kira_ambient_drop.c' '$ROOT_DIR/src/common/kira_crypto.c' '$ROOT_DIR/src/ai/kira_output_guard.c' '$ROOT_DIR/src/ai/kira_arg_sanitize.c' '$t' -lm -o '$bin' && '$bin'"
    elif [[ "$base" == "test_w30_t1" ]]; then
        cmd="cd '$ROOT_DIR' && gcc -std=c11 -O2 -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$ROOT_DIR/src/init/kira_charge.c' '$ROOT_DIR/src/common/kira_fs_atomic.c' '$ROOT_DIR/src/common/kira_kabi612.c' '$ROOT_DIR/src/runtime/core/kira_ns.c' '$ROOT_DIR/src/common/kira_quorum_probe.c' '$ROOT_DIR/src/common/kira_crypto.c' '$t' -lm -o '$bin' && '$bin'"
    elif [[ "$base" == "test_w30_t2" ]]; then
        cmd="cd '$ROOT_DIR' && gcc -std=c11 -O2 -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$ROOT_DIR/src/compositor/kira_spatial_strip.c' '$ROOT_DIR/src/compositor/kira_sdf_gfx.c' '$ROOT_DIR/src/compositor/fb.c' '$ROOT_DIR/src/ai/kira_md.c' '$ROOT_DIR/src/common/kira_utf8.c' '$t' -lm -o '$bin' && '$bin'"
    elif [[ "$base" == "test_w30_t3" ]]; then
        cmd="cd '$ROOT_DIR' && gcc -std=c11 -O2 -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$ROOT_DIR/src/runtime/core/kira_portal_fd.c' '$ROOT_DIR/src/runtime/android/kira_waydroid.c' '$ROOT_DIR/src/runtime/win32/kira_gaming.c' '$t' -o '$bin' && '$bin'"
    elif [[ "$base" == "test_w30_t4" ]]; then
        cmd="cd '$ROOT_DIR' && gcc -std=c11 -O2 -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$ROOT_DIR/src/ai/kira_sampler.c' '$ROOT_DIR/src/ai/kira_rope.c' '$ROOT_DIR/src/ai/kira_spec_decode.c' '$ROOT_DIR/src/ai/kira_skill_cfi.c' '$ROOT_DIR/src/common/kira_crypto.c' '$t' -lm -o '$bin' && '$bin'"
    elif [[ "$base" == "test_w31_t1" ]]; then
        cmd="cd '$ROOT_DIR' && gcc -std=c11 -O2 -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$ROOT_DIR/src/init/kira_depfence.c' '$ROOT_DIR/src/init/kira_pnparb.c' '$ROOT_DIR/src/init/kira_seccomp_audit.c' '$ROOT_DIR/src/ctl/kira_scx_watch.c' '$ROOT_DIR/src/init/kira_uevent.c' '$ROOT_DIR/src/common/kira_quorum_probe.c' '$ROOT_DIR/src/common/kira_crypto.c' '$t' -o '$bin' && '$bin'"
    elif [[ "$base" == "test_w31_t2" ]]; then
        cmd="cd '$ROOT_DIR' && gcc -std=c11 -O2 -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$t' -o '$bin' && '$bin'"
    elif [[ "$base" == "test_w31_t3" ]]; then
        cmd="cd '$ROOT_DIR' && gcc -std=c11 -O2 -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$ROOT_DIR/src/runtime/core/kira_pwa.c' '$ROOT_DIR/src/runtime/android/kira_waydroid.c' '$ROOT_DIR/src/pkg/kira_mdns.c' '$ROOT_DIR/src/runtime/core/kira_landlock.c' '$t' -o '$bin' && '$bin'"
    elif [[ "$base" == "test_w31_t4" ]]; then
        cmd="cd '$ROOT_DIR' && gcc -std=c11 -O2 -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$ROOT_DIR/src/ai/kira_ifc.c' '$ROOT_DIR/src/common/kira_ambient_drop.c' '$ROOT_DIR/src/common/kira_thermal_router.c' '$ROOT_DIR/src/ai/kira_rag_index.c' '$ROOT_DIR/src/ai/kira_gguf.c' '$ROOT_DIR/src/common/kira_utf8.c' '$ROOT_DIR/src/ai/kira_jsonrpc.c' '$ROOT_DIR/src/common/kira_crypto.c' '$t' -lm -o '$bin' && '$bin'"
    elif [[ "$base" == "test_w32" ]]; then
        cmd="cd '$ROOT_DIR' && gcc -std=c11 -O2 -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$ROOT_DIR/src/runtime/core/kira_uad.c' '$ROOT_DIR/src/runtime/core/kira_shot.c' '$ROOT_DIR/src/runtime/gpu/kira_shader.c' '$ROOT_DIR/src/common/kira_crypto.c' '$t' -lm -o '$bin' && '$bin'"
    elif [[ "$base" == "test_w33_mac_bundle" ]]; then
        cmd="cd '$ROOT_DIR' && gcc -std=c11 -O2 -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$ROOT_DIR/src/runtime/apple/kira_plist.c' '$ROOT_DIR/src/runtime/apple/kira_mac_bundle.c' '$t' -o '$bin' && '$bin'"
    elif [[ "$base" == "test_argbuf_vk" ]]; then
        cmd="cd '$ROOT_DIR' && gcc -std=c11 -O2 -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$ROOT_DIR/src/runtime/apple/kira_argbuf_vk.c' '$ROOT_DIR/src/runtime/apple/kira_metal_vk.c' '$ROOT_DIR/src/runtime/gpu/kira_vk_sync2.c' '$t' -o '$bin' && '$bin'"
    elif [[ "$base" == "test_w33_darwin_metal" ]]; then
        cmd="cd '$ROOT_DIR' && gcc -std=c11 -O2 -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$ROOT_DIR/src/runtime/apple/kira_darwin_abi.c' '$ROOT_DIR/src/runtime/apple/kira_metal_vk.c' '$ROOT_DIR/src/runtime/gpu/kira_vk_sync2.c' '$t' -o '$bin' && '$bin'"
    elif [[ "$base" == "test_w33_ios_runtime" ]]; then
        cmd="cd '$ROOT_DIR' && gcc -std=c11 -O2 -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$ROOT_DIR/src/runtime/apple/kira_ipa.c' '$ROOT_DIR/src/runtime/apple/kira_ios_sandbox.c' '$t' -o '$bin' && '$bin'"
    elif [[ "$base" == "test_w41_t1_e2e" ]]; then
        cmd="cd '$ROOT_DIR' && gcc -std=c11 -O2 -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$ROOT_DIR/src/init/kira_apfs_clone.c' '$ROOT_DIR/src/init/kira_sip_gate.c' '$ROOT_DIR/src/init/kira_springboard.c' '$ROOT_DIR/src/init/kira_darling_mach.c' '$ROOT_DIR/src/init/kira_wait_graph.c' '$ROOT_DIR/src/init/kira_task_coalition.c' '$ROOT_DIR/src/init/kira_net_policy_fd.c' '$ROOT_DIR/src/pkg/kira_trust_chain.c' '$ROOT_DIR/src/init/kira_boot_order_dag.c' '$ROOT_DIR/src/init/kira_w41_t1_init_bridge.c' '$ROOT_DIR/src/ctl/kira_w41_t1_ctl_bridge.c' '$t' -o '$bin' && '$bin'"
    elif [[ "$base" == "test_w33_uikit_and_e2e" ]]; then
        cmd="cd '$ROOT_DIR' && gcc -std=c11 -O2 -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$ROOT_DIR/src/runtime/apple/kira_ios_uikit_bridge.c' '$ROOT_DIR/src/runtime/apple/kira_plist.c' '$ROOT_DIR/src/runtime/apple/kira_ios_sandbox.c' '$ROOT_DIR/src/runtime/apple/kira_metal_vk.c' '$ROOT_DIR/src/runtime/gpu/kira_vk_sync2.c' '$ROOT_DIR/src/runtime/apple/kira_darwin_abi.c' '$t' -o '$bin' && '$bin'"
    elif [[ "$base" == "test_w42_t3_abi_apple" ]]; then
        cmd="cd '$ROOT_DIR' && gcc -std=c11 -O2 -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$ROOT_DIR/src/runtime/abi/kira_abins.c' '$ROOT_DIR/src/runtime/abi/kira_fault_bridge.c' '$ROOT_DIR/src/runtime/apple/kira_dyld4_fixups.c' '$t' -o '$bin' && '$bin'"
    elif [[ "$base" == "test_w42_t3_io_android_vm" ]]; then
        cmd="cd '$ROOT_DIR' && gcc -std=c11 -O2 -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$ROOT_DIR/src/runtime/io/kira_uring_netpipe.c' '$ROOT_DIR/src/runtime/android/kira_waydroid_art.c' '$ROOT_DIR/src/runtime/vm/kira_cros_mvm.c' '$t' -o '$bin' && '$bin'"
    elif [[ "$base" == "test_w42_t4_ai_stack" ]]; then
        cmd="cd '$ROOT_DIR' && gcc -std=c11 -O2 -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$ROOT_DIR/src/ai/kira_w42_capgate.c' '$ROOT_DIR/src/ai/kira_w42_stream_ux.c' '$ROOT_DIR/src/ai/kira_w42_graph_bm25.c' '$ROOT_DIR/src/ai/kira_w42_bitpack158.c' '$t' -o '$bin' && '$bin'"
    elif [[ "$base" == "test_wave45_t2_compositor" ]]; then
        cmd="cd '$ROOT_DIR' && gcc -std=c11 -O2 -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$ROOT_DIR/src/compositor/kira_w45_iosurface.c' '$ROOT_DIR/src/compositor/kira_w45_coreaudio_hal.c' '$ROOT_DIR/src/compositor/kira_w45_continuity.c' '$ROOT_DIR/src/compositor/kira_w45_android_input.c' '$ROOT_DIR/src/compositor/kira_w45_t2_bridge.c' '$ROOT_DIR/src/compositor/kira_w45_render_polish.c' '$t' -lm -o '$bin' && '$bin'"
    elif [[ "$base" == "test_wave45_t4_ai_qa" || "$base" == "test_wave45_t4_ai_bench" ]]; then
        cmd="cd '$ROOT_DIR' && gcc -std=c11 -O2 -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$ROOT_DIR/src/ai/kira_w45_mla_cache.c' '$ROOT_DIR/src/ai/kira_w45_mxfp4_kernels.c' '$ROOT_DIR/src/ai/kira_w45_camel_taint.c' '$ROOT_DIR/src/ai/kira_w45_apple_ai_mcp.c' '$ROOT_DIR/src/ai/kira_w45_t4_bridge.c' '$t' -lm -o '$bin' && '$bin'"
    elif [[ "$base" == "test_wave45_t1_core_security" ]]; then
        cmd="cd '$ROOT_DIR' && gcc -std=c11 -O2 -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$ROOT_DIR/src/init/kira_ios_ext_host.c' '$ROOT_DIR/src/init/kira_seclave_vault.c' '$ROOT_DIR/src/init/kira_firmware_recovery.c' '$ROOT_DIR/src/init/kira_tcc_audit.c' '$ROOT_DIR/src/init/kira_mach_voucher.c' '$ROOT_DIR/src/init/kira_linux7_landlock.c' '$ROOT_DIR/src/init/kira_w45_t1_init_bridge.c' '$ROOT_DIR/src/ctl/kira_w45_t1_ctl_bridge.c' '$t' -o '$bin' && '$bin'"
    elif [[ "$base" == "test_wave47_t3_universal_runtime" ]]; then
        cmd="cd '$ROOT_DIR' && gcc -std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror -Wvla -I'$ROOT_DIR/include' '$ROOT_DIR/src/runtime/apple/kira_mach_bridge.c' '$ROOT_DIR/src/runtime/apple/kira_metal_vk.c' '$ROOT_DIR/src/runtime/gpu/kira_vk_sync2.c' '$ROOT_DIR/src/runtime/apple/kira_mac_bundle.c' '$ROOT_DIR/src/runtime/apple/kira_plist.c' '$ROOT_DIR/src/runtime/apple/kira_ios_sandbox.c' '$ROOT_DIR/src/runtime/apple/kira_darwin_abi.c' '$ROOT_DIR/src/runtime/apple/kira_ipa.c' '$ROOT_DIR/src/runtime/apple/kira_ios_uikit_bridge.c' '$ROOT_DIR/src/runtime/core/kira_vpn.c' '$ROOT_DIR/src/runtime/vm/kira_cros_mvm.c' '$ROOT_DIR/src/runtime/android/kira_waydroid.c' '$ROOT_DIR/src/runtime/core/kira_pwa.c' '$ROOT_DIR/src/runtime/core/kira_seccomp.c' '$ROOT_DIR/src/runtime/core/kira_landlock.c' '$ROOT_DIR/src/common/kira_crypto.c' '$t' -lm -o '$bin' && '$bin'"
    elif [[ "$base" == "test_wave47_t4_ai_qa" ]]; then
        cmd="cd '$ROOT_DIR' && gcc -std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$ROOT_DIR/src/ai/kira_mcp_pin.c' '$ROOT_DIR/src/ai/kira_gguf.c' '$ROOT_DIR/src/common/kira_utf8.c' '$t' -lm -o '$bin' && '$bin'"
    elif [[ "$base" == "test_team4_adversarial_qa" ]]; then
        cmd="cd '$ROOT_DIR' && gcc -std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror -Wvla -I'$ROOT_DIR/include' '$ROOT_DIR/src/pkg/kira_keyseal.c' '$ROOT_DIR/src/ai/kira_arg_sanitize.c' '$ROOT_DIR/src/ai/kira_output_guard.c' '$ROOT_DIR/src/ai/kira_gguf.c' '$ROOT_DIR/src/ai/kira_jsonrpc.c' '$ROOT_DIR/src/common/kira_crypto.c' '$ROOT_DIR/src/common/kira_utf8.c' '$t' -lm -o '$bin' && '$bin'"
    elif [[ "$base" == "test_t1_darwin_linux7_hardening" ]]; then
        cmd="cd '$ROOT_DIR' && gcc -std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$ROOT_DIR/src/init/kira_sip_gate.c' '$ROOT_DIR/src/init/kira_seclave_vault.c' '$ROOT_DIR/src/init/kira_linux7_landlock.c' '$ROOT_DIR/src/init/kira_mach_cap.c' '$ROOT_DIR/src/common/kira_crypto.c' '$t' -o '$bin' && '$bin'"
    elif [[ "$base" == "test_wave47_t1_core_security" ]]; then
        cmd="cd '$ROOT_DIR' && gcc -std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$ROOT_DIR/src/init/kira_cgroupv2.c' '$ROOT_DIR/src/ctl/kira_w45_t1_ctl_bridge.c' '$ROOT_DIR/src/init/kira_seclave_vault.c' '$ROOT_DIR/src/init/kira_firmware_recovery.c' '$ROOT_DIR/src/init/kira_tcc_audit.c' '$ROOT_DIR/src/init/kira_mach_voucher.c' '$ROOT_DIR/src/init/kira_logq.c' '$ROOT_DIR/src/pkg/kira_prov_gate.c' '$ROOT_DIR/src/common/kira_crypto.c' '$ROOT_DIR/src/common/kira_ed25519.c' '$t' -lm -o '$bin' && '$bin'"
    elif [[ "$base" == "test_adversarial_abi" ]]; then
        cmd="cd '$ROOT_DIR' && gcc -std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$ROOT_DIR/src/runtime/abi/kira_abins.c' '$ROOT_DIR/src/runtime/abi/kira_fault_bridge.c' '$t' -lm -o '$bin' && '$bin'"
    elif [[ "$base" == "test_adversarial_android" ]]; then
        cmd="cd '$ROOT_DIR' && gcc -std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$ROOT_DIR/src/runtime/android/kira_adb.c' '$ROOT_DIR/src/runtime/android/kira_android_aab.c' '$ROOT_DIR/src/runtime/android/kira_android_art.c' '$ROOT_DIR/src/runtime/android/kira_android_binder_rpc.c' '$ROOT_DIR/src/runtime/android/kira_android_keystore.c' '$ROOT_DIR/src/runtime/android/kira_android_selinux.c' '$ROOT_DIR/src/runtime/android/kira_android_zygote.c' '$ROOT_DIR/src/runtime/android/kira_apk.c' '$ROOT_DIR/src/runtime/android/kira_apk_manifest.c' '$ROOT_DIR/src/runtime/android/kira_art16_gate.c' '$ROOT_DIR/src/runtime/android/kira_binder.c' '$ROOT_DIR/src/runtime/android/kira_binderbox.c' '$ROOT_DIR/src/runtime/android/kira_dex.c' '$ROOT_DIR/src/runtime/android/kira_gpu_ioctl.c' '$ROOT_DIR/src/runtime/android/kira_waydroid.c' '$ROOT_DIR/src/runtime/android/kira_waydroid_art.c' '$t' -lm -o '$bin' && '$bin'"
    elif [[ "$base" == "test_adversarial_apple" ]]; then
        cmd="cd '$ROOT_DIR' && gcc -std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$ROOT_DIR/src/runtime/apple/kira_argbuf_vk.c' '$ROOT_DIR/src/runtime/apple/kira_darwin_abi.c' '$ROOT_DIR/src/runtime/apple/kira_dyld4_fixups.c' '$ROOT_DIR/src/runtime/apple/kira_dyld_cache.c' '$ROOT_DIR/src/runtime/apple/kira_ios_sandbox.c' '$ROOT_DIR/src/runtime/apple/kira_ios_uikit_bridge.c' '$ROOT_DIR/src/runtime/apple/kira_ipa.c' '$ROOT_DIR/src/runtime/apple/kira_mac_bundle.c' '$ROOT_DIR/src/runtime/apple/kira_mach_bridge.c' '$ROOT_DIR/src/runtime/apple/kira_mach_guard.c' '$ROOT_DIR/src/runtime/apple/kira_macho.c' '$ROOT_DIR/src/runtime/apple/kira_mesh_icb.c' '$ROOT_DIR/src/runtime/apple/kira_metal_vk.c' '$ROOT_DIR/src/runtime/apple/kira_plist.c' '$ROOT_DIR/src/runtime/apple/kira_scene_fsm.c' '$ROOT_DIR/src/runtime/apple/kira_trie_bind.c' '$ROOT_DIR/src/runtime/gpu/kira_vk_sync2.c' '$t' -lm -o '$bin' && '$bin'"
    elif [[ "$base" == "test_adversarial_core_containers" ]]; then
        cmd="cd '$ROOT_DIR' && gcc -std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$ROOT_DIR/src/runtime/core/kira_oci_image.c' '$ROOT_DIR/src/runtime/core/kira_flatpak.c' '$ROOT_DIR/src/runtime/core/kira_pwa.c' '$ROOT_DIR/src/runtime/core/kira_compat_capsule.c' '$ROOT_DIR/src/runtime/core/kira_fast_acl.c' '$ROOT_DIR/src/runtime/core/kira_obj_table.c' '$ROOT_DIR/src/runtime/core/kira_proto_vm.c' '$ROOT_DIR/src/runtime/core/kira_landlock.c' '$ROOT_DIR/src/common/kira_crypto.c' '$ROOT_DIR/src/common/kira_ed25519.c' '$t' -lm -o '$bin' && '$bin'"
    elif [[ "$base" == "test_adversarial_core_sys" ]]; then
        cmd="cd '$ROOT_DIR' && gcc -std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$ROOT_DIR/src/runtime/core/kira_cgroup.c' '$ROOT_DIR/src/runtime/core/kira_dhcp.c' '$ROOT_DIR/src/runtime/core/kira_fhr_ring.c' '$ROOT_DIR/src/runtime/core/kira_fw.c' '$ROOT_DIR/src/runtime/core/kira_gamepad.c' '$ROOT_DIR/src/runtime/core/kira_gprof.c' '$ROOT_DIR/src/runtime/core/kira_haptics.c' '$ROOT_DIR/src/runtime/core/kira_hid.c' '$ROOT_DIR/src/runtime/core/kira_horizon_dns.c' '$ROOT_DIR/src/runtime/core/kira_hud.c' '$ROOT_DIR/src/runtime/core/kira_perm.c' '$ROOT_DIR/src/runtime/core/kira_prof.c' '$ROOT_DIR/src/runtime/core/kira_shot.c' '$ROOT_DIR/src/runtime/core/kira_sockmon.c' '$ROOT_DIR/src/runtime/core/kira_uad.c' '$ROOT_DIR/src/runtime/core/kira_vpn.c' '$ROOT_DIR/src/common/kira_crypto.c' '$t' -lm -o '$bin' && '$bin'"
    elif [[ "$base" == "test_adversarial_elf_core" ]]; then
        cmd="cd '$ROOT_DIR' && gcc -std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$ROOT_DIR/src/runtime/core/kira_elf_dyn.c' '$ROOT_DIR/src/runtime/core/kira_elf_sym.c' '$ROOT_DIR/src/runtime/core/kira_elf_reloc.c' '$ROOT_DIR/src/runtime/core/kira_elf_ldso.c' '$ROOT_DIR/src/runtime/core/kira_ebpf_elf.c' '$t' -lm -o '$bin' && '$bin'"
    elif [[ "$base" == "test_adversarial_gpu" ]]; then
        cmd="cd '$ROOT_DIR' && gcc -std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$ROOT_DIR/src/runtime/gpu/kira_shader.c' '$ROOT_DIR/src/runtime/gpu/kira_shader_spirv.c' '$ROOT_DIR/src/runtime/gpu/kira_vk_desc.c' '$ROOT_DIR/src/runtime/gpu/kira_vk_mem.c' '$ROOT_DIR/src/runtime/gpu/kira_vk_sync2.c' '$ROOT_DIR/src/runtime/gpu/kira_vulkan_pipeline.c' '$ROOT_DIR/src/common/kira_crypto.c' '$t' -lm -o '$bin' && '$bin'"
    elif [[ "$base" == "test_adversarial_io" ]]; then
        cmd="cd '$ROOT_DIR' && gcc -std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$ROOT_DIR/src/runtime/io/kira_uring_netpipe.c' '$t' -lm -o '$bin' && '$bin'"
    elif [[ "$base" == "test_adversarial_vm" ]]; then
        cmd="cd '$ROOT_DIR' && gcc -std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$ROOT_DIR/src/runtime/vm/kira_cros_mvm.c' '$t' -lm -o '$bin' && '$bin'"
    elif [[ "$base" == "test_adversarial_win32" ]]; then
        cmd="cd '$ROOT_DIR' && gcc -std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$ROOT_DIR/src/runtime/win32/kira_dxvk.c' '$ROOT_DIR/src/runtime/win32/kira_gamemode.c' '$ROOT_DIR/src/runtime/win32/kira_gaming.c' '$ROOT_DIR/src/runtime/win32/kira_pe.c' '$ROOT_DIR/src/runtime/win32/kira_reg.c' '$ROOT_DIR/src/runtime/win32/kira_shimdb.c' '$ROOT_DIR/src/runtime/win32/kira_steam_compat.c' '$ROOT_DIR/src/runtime/win32/kira_vdf.c' '$t' -lm -o '$bin' && '$bin'"
    else
        name="intg:tests/${base}.c"
        cmd="cd '$ROOT_DIR' && gcc -std=c11 -O2 -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$t' -lm -o '$bin' && '$bin'"
    fi

    TEST_NAMES+=("$name")
    TEST_CMDS+=("$cmd")
    TEST_COUNT=$((TEST_COUNT + 1))
done

# Dispatch independent C test compile+run jobs across the bounded worker pool.
for ((idx = 0; idx < TEST_COUNT; idx++)); do
    [ "$QA_ABORTED" -ne 0 ] && break
    wait_for_slot
    run_parallel_test "$idx" "${TEST_NAMES[$idx]}" "${TEST_CMDS[$idx]}" &
    CHILD_PIDS+=("$!")
done

# Wait for all workers to finish before collecting results.
if [ "${#CHILD_PIDS[@]}" -gt 0 ]; then
    for pid in "${CHILD_PIDS[@]}"; do
        wait "$pid" 2>/dev/null || true
    done
fi
CHILD_PIDS=()

# Collect results and emit failure logs in deterministic test index order.
for ((idx = 0; idx < TEST_COUNT; idx++)); do
    meta="$QA_TMP/test_${idx}.meta"
    log="$QA_TMP/test_${idx}.log"
    name="${TEST_NAMES[$idx]}"
    if [ -f "$meta" ]; then
        IFS=$'\t' read -r status dur rc _meta_name <"$meta"
    else
        status="FAIL"
        dur=0
        rc=1
    fi
    if [ "$status" = "PASS" ]; then
        PASS=$((PASS + 1))
        ROWS+=("$(printf " %-38s | PASS   | %-10s | exit 0" "$name" "${dur}ms")")
    else
        FAIL=$((FAIL + 1))
        detail="exit ${rc}"
        [ "$rc" -eq 124 ] && detail="timeout (${KIRA_QA_TIMEOUT}s)"
        ROWS+=("$(printf " %-38s | FAIL   | %-10s | %s" "$name" "${dur}ms" "$detail")")
        echo "  [FAIL] $name ($detail)"
        [ -f "$log" ] && sed 's/^/    | /' "$log"
    fi
done

echo ""
echo "================================================================================"
echo " KiraOS v0.1.0-alpha End-to-End QA Summary"
echo "================================================================================"
printf " %-38s | %-6s | %-10s | %s\n" "CHECK" "STATUS" "DURATION" "DETAILS"
echo " ---------------------------------------+--------+------------+-----------------"
for r in "${ROWS[@]}"; do
    echo "$r"
done
echo "--------------------------------------------------------------------------------"
echo " TOTAL: $((PASS + FAIL + SKIP))   PASS: $PASS   FAIL: $FAIL   SKIP: $SKIP"
echo "================================================================================"
[ "$FAIL" -eq 0 ]
