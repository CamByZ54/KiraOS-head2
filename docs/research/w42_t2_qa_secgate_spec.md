# Wave 42 Team 2 — Security Gate (`94a`/`94b`) & QA Suite Spec

Target insertion points:
- `scripts/kira-security-gate.sh`: immediately after Check `93b` (line 4243, before `# Summary`).
- `scripts/kira-qa-suite.sh`: add the `test_w42_t2_e2e` `elif` branch inside the test loop (after `test_w41_t1_e2e`, line 159) and the live QA `run_check` assertions right after `done` (line 165, before the QA Summary banner).

---

## 1. `scripts/kira-security-gate.sh` — Checks `94a` & `94b`

```bash
# ------------------------------------------------------------------------------
# Check 94a/94b: Wave 42 Team 2 AluminiumShell Compositor, 0 B .bss, FORTIFY=3 & Shell Assets
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 94: Wave 42 Team 2 compositor symbols, 0 B .bss, _FORTIFY_SOURCE=3 & shell assets ---"
w42_comp_bin="$ROOT_DIR/build/kira-compositor"
w42_missing_syms=""
if [[ ! -x "$w42_comp_bin" ]]; then
    w42_missing_syms="missing-binary"
else
    w42_symtab="$(nm -g --defined-only "$w42_comp_bin" 2>/dev/null || readelf -Ws "$w42_comp_bin" 2>/dev/null || true)"
    for _sym in \
        kira_aluminium_shell_compute_layout \
        kira_folio_cull_occluded \
        kira_signpost_compute_stats \
        kira_w42_comp_commit_frame \
        kira_w42_sdf_kern_advance
    do
        if ! printf '%s\n' "$w42_symtab" | grep -Eq "(^|[[:space:]])${_sym}($|[[:space:]])"; then
            w42_missing_syms+="${_sym} "
        fi
    done
fi

w42_bss_bytes=0
w42_obj_count=0
while IFS= read -r _obj; do
    [[ -f "$_obj" ]] || continue
    w42_obj_count=$((w42_obj_count + 1))
    _obj_bss="$(size -B "$_obj" 2>/dev/null | awk 'NR==2 { print $3+0 }' || echo 0)"
    w42_bss_bytes=$((w42_bss_bytes + ${_obj_bss:-0}))
done < <(find "$ROOT_DIR/build" -maxdepth 4 -type f \( \
    -name 'kira_aluminium_shell.o' -o -name 'kira_folio_cull.o' \
    -o -name 'kira_signpost.o' -o -name 'kira_w42_*.o' \) 2>/dev/null)

w42_static_hits=""
while IFS= read -r _src; do
    [[ -f "$_src" ]] || continue
    _hit="$(grep -nE '^static[[:space:]]+' "$_src" \
        | grep -vE '^([0-9]+):static[[:space:]]+(const|inline|__attribute__|_Static_assert)' \
        | grep -vE '\(' || true)"
    if [[ -n "$_hit" ]]; then
        w42_static_hits+="${_src} "
    fi
done < <(find "$ROOT_DIR/src/compositor" -maxdepth 2 -type f \( \
    -name 'kira_aluminium_shell.c' -o -name 'kira_folio_cull.c' \
    -o -name 'kira_signpost.c' -o -name 'kira_w42_*.c' \) 2>/dev/null)

w42_fortify_ok=0
if grep -qE '_FORTIFY_SOURCE=3' "$ROOT_DIR/Makefile" \
    && readelf -Ws "$w42_comp_bin" 2>/dev/null | grep -Eq '__[a-z0-9_]+_chk(@|$)'; then
    w42_fortify_ok=1
fi

if [[ -z "$w42_missing_syms" && "$w42_bss_bytes" -eq 0 && -z "$w42_static_hits" && "$w42_fortify_ok" -eq 1 ]]; then
    pass "Check 94a: Wave 42 Team 2 compositor 5/5 live symbols, 0 B .bss (${w42_obj_count} objs, 0 mutable static globals) & _FORTIFY_SOURCE=3 verified"
else
    fail "Check 94a: Wave 42 Team 2 compositor audit failed (missing_syms='${w42_missing_syms}' bss=${w42_bss_bytes}B static_hits='${w42_static_hits}' fortify=${w42_fortify_ok})"
fi

w42_index="$ROOT_DIR/shell/public/index.html"
w42_missing_assets=""
w42_unlinked_assets=""
for _asset in \
    "shell/public/css/w42_aluminium_glass.css" \
    "shell/public/js/w42_island_control.js" \
    "shell/public/js/w42_stage_springboard.js" \
    "shell/public/js/w42_apps_polish.js"
do
    if [[ ! -f "$ROOT_DIR/$_asset" ]]; then
        w42_missing_assets+="${_asset} "
    else
        _rel="${_asset#shell/public/}"
        if [[ ! -f "$w42_index" ]] || ! grep -qF "$_rel" "$w42_index"; then
            w42_unlinked_assets+="${_rel} "
        fi
    fi
done

w42_ppm="/tmp/kira_w42_secgate.ppm"
rm -f "$w42_ppm"
w42_ppm_rc=0
w42_ppm_magic=""
w42_ppm_bytes=0
if [[ -x "$w42_comp_bin" ]]; then
    timeout 15 "$w42_comp_bin" --render-ppm "$w42_ppm" >/dev/null 2>&1 || w42_ppm_rc=$?
    if [[ "$w42_ppm_rc" -eq 0 && -f "$w42_ppm" ]]; then
        w42_ppm_magic="$(head -c 2 "$w42_ppm" 2>/dev/null || true)"
        w42_ppm_bytes="$(kira_file_size "$w42_ppm")"
    fi
else
    w42_ppm_rc=127
fi
rm -f "$w42_ppm"

if [[ -z "$w42_missing_assets" && -z "$w42_unlinked_assets" \
    && "$w42_ppm_rc" -eq 0 && "$w42_ppm_magic" == "P6" && "$w42_ppm_bytes" -gt 100000 ]]; then
    pass "Check 94b: Wave 42 Team 2 shell assets linked in index.html & compositor --render-ppm valid P6 (${w42_ppm_bytes} B > 100000 B)"
else
    fail "Check 94b: Wave 42 Team 2 shell/PPM gate failed (missing='${w42_missing_assets}' unlinked='${w42_unlinked_assets}' ppm_rc=${w42_ppm_rc} magic='${w42_ppm_magic}' bytes=${w42_ppm_bytes})"
fi
```

---

## 2. `scripts/kira-qa-suite.sh` — Wave 42 Team 2 Live QA Assertions

### 2a. E2E Unit Test Branch (inside `for t in ...` loop, after `test_w41_t1_e2e`)

```bash
    elif [[ "$base" == "test_w42_t2_e2e" ]]; then
        run_check "unit:tests/${base}.c" bash -c "cd '$ROOT_DIR' && gcc -std=c11 -O2 -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$ROOT_DIR/src/compositor/kira_aluminium_shell.c' '$ROOT_DIR/src/compositor/kira_folio_cull.c' '$ROOT_DIR/src/compositor/kira_signpost.c' '$ROOT_DIR/src/compositor/kira_w42_comp_bridge.c' '$ROOT_DIR/src/compositor/kira_w42_sdf_kern.c' '$t' -lm -o '$bin' && '$bin'"
```

### 2b. Live Compositor & Shell QA Assertions (immediately after `done`, before Summary)

```bash
run_check "w42-t2: compositor live symbols" bash -c '
    set -euo pipefail
    bin="$1/build/kira-compositor"
    test -x "$bin"
    syms="$(nm -g --defined-only "$bin" 2>/dev/null || readelf -Ws "$bin")"
    for s in kira_aluminium_shell_compute_layout kira_folio_cull_occluded kira_signpost_compute_stats kira_w42_comp_commit_frame kira_w42_sdf_kern_advance; do
        printf "%s\n" "$syms" | grep -Eq "(^|[[:space:]])${s}($|[[:space:]])"
    done
' _ "$ROOT_DIR"

run_check "w42-t2: compositor --render-ppm P6" bash -c '
    set -euo pipefail
    ppm="$2/kira_w42_qa.ppm"
    rm -f "$ppm"
    timeout 15 "$1/build/kira-compositor" --render-ppm "$ppm"
    test "$(head -c 2 "$ppm")" = "P6"
    test "$(stat -c%s "$ppm")" -gt 100000
    rm -f "$ppm"
' _ "$ROOT_DIR" "$QA_LOG_DIR"

run_check "w42-t2: shell assets & index.html" bash -c '
    set -euo pipefail
    idx="$1/shell/public/index.html"
    NODE_BIN="$(command -v node || echo /home/spark/toolchain/tools/node/bin/node)"
    for rel in css/w42_aluminium_glass.css js/w42_island_control.js js/w42_stage_springboard.js js/w42_apps_polish.js; do
        test -f "$1/shell/public/$rel"
        grep -qF "$rel" "$idx"
        case "$rel" in js/*.js) "$NODE_BIN" --check "$1/shell/public/$rel" ;; esac
    done
' _ "$ROOT_DIR"
```
