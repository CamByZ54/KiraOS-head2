# Wave 42 Team 4 — QA & Security Gate (`96a`/`96b`) Specification

**Target Insertion Points:**
- `scripts/kira-security-gate.sh`: immediately after Check `95b` (line `4330`, before `# Summary` at line `4332`).
- `scripts/kira-qa-suite.sh`: add the `test_w42_t4_ai_stack` `elif` branch inside the `for t in ...` loop (after `test_w42_t3_io_android_vm` at line `165`, before `else`), plus live `kira-ai` Wave 42 smoke checks after `done` (line `169`).

**Wave 42 Team 4 Module Inventory (5 C11 Modules + 5 Headers, `-D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror`):**
1. `src/ai/kira_w42_capgate.c` / `include/kira_w42_capgate.h` — `kira_w42_capgate_selftest`
2. `src/ai/kira_w42_stream_ux.c` / `include/kira_w42_stream_ux.h` — `kira_w42_stream_ux_selftest`
3. `src/ai/kira_w42_graph_bm25.c` / `include/kira_w42_graph_bm25.h` — `kira_w42_graph_bm25_selftest`
4. `src/ai/kira_w42_bitpack158.c` / `include/kira_w42_bitpack158.h` — `kira_w42_bitpack158_selftest`
5. `src/ai/kira_t4_w42_wiring.c` / `include/kira_t4_w42_wiring.h` — `kira_ai_w42_selftest`, `kira_ai_w42_status_json`

## 1. `scripts/kira-security-gate.sh` — Check `96a` (Modules, `nm` Linkage, `DT_NEEDED` & Path Hygiene)

```bash
# ------------------------------------------------------------------------------
# Check 96a/96b: Wave 42 Team 4 KiraAI Stack, Live Status/Selftest & 4.000 MiB Cap
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 96: Wave 42 Team 4 C11 modules, nm linkage, DT_NEEDED, live status/selftest & 4.000 MiB cap ---"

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
w42_t4_needed=""
if [[ -x "$ROOT_DIR/build/kira-ai" ]]; then
    _nm96="$(nm -n "$ROOT_DIR/build/kira-ai" 2>/dev/null || true)"
    for _sym in "${w42_t4_syms[@]}"; do
        printf '%s\n' "$_nm96" | grep -Eq "[[:space:]][TtWw][[:space:]]+${_sym}$" \
            && w42_t4_nm_hits=$((w42_t4_nm_hits + 1))
    done
    w42_t4_needed="$(readelf -d "$ROOT_DIR/build/kira-ai" 2>/dev/null \
        | sed -n 's/.*(NEEDED).*Shared library: \[\([^]]*\)\].*/\1/p' \
        | LC_ALL=C sort | paste -sd, -)"
fi

_w42_t4_wd_pat="/working""_dir/"
w42_t4_hardcoded=0
if [[ "$w42_t4_missing" -eq 0 ]]; then
    w42_t4_hardcoded="$(grep -F "$_w42_t4_wd_pat" \
        "${w42_t4_srcs[@]/#/$ROOT_DIR/}" \
        "${w42_t4_hdrs[@]/#/$ROOT_DIR/}" 2>/dev/null | wc -l | tr -d '[:space:]')"
fi

if [[ "$w42_t4_missing" -eq 0 \
    && "$w42_t4_nm_hits" -eq 5 \
    && "$w42_t4_needed" == "libc.so.6,libm.so.6" \
    && "$w42_t4_hardcoded" -eq 0 ]]; then
    pass "Check 96a: Wave 42 Team 4 5/5 C11 modules+headers verified (5/5 nm syms in kira-ai, DT_NEEDED=${w42_t4_needed}, 0 hardcoded workspace paths)"
else
    fail "Check 96a: Wave 42 Team 4 static/ELF check failed (missing=${w42_t4_missing} nm=${w42_t4_nm_hits}/5 needed='${w42_t4_needed}' hardcoded=${w42_t4_hardcoded})"
fi
```

## 2. `scripts/kira-security-gate.sh` — Check `96b` (Live `--w42-status`, `--w42-selftest` & `4.000 MiB` Cap)

```bash
w42_t4_status_rc=0
w42_t4_json="$("$ROOT_DIR/build/kira-ai" --w42-status --json 2>/dev/null)" || w42_t4_status_rc=$?
w42_t4_st_rc=0
"$ROOT_DIR/build/kira-ai" --w42-selftest >/dev/null 2>&1 || w42_t4_st_rc=$?

w42_t4_bytes=0
for _b in kira-init kira-run kira-pkg kira-ai kira-compositor kira-ctl; do
    w42_t4_bytes=$((w42_t4_bytes + $(stat -c%s "$ROOT_DIR/build/$_b" 2>/dev/null || echo 0)))
done

if [[ "$w42_t4_status_rc" -eq 0 ]] \
    && printf '%s' "$w42_t4_json" | grep -qE '"wave"[[:space:]]*:[[:space:]]*42' \
    && printf '%s' "$w42_t4_json" | grep -qE '"team"[[:space:]]*:[[:space:]]*4' \
    && printf '%s' "$w42_t4_json" | grep -qE '"all_ok"[[:space:]]*:[[:space:]]*true' \
    && [[ "$w42_t4_st_rc" -eq 0 && "$w42_t4_bytes" -gt 0 && "$w42_t4_bytes" -le 4194304 ]]; then
    pass "Check 96b: Live kira-ai --w42-status --json (wave=42, team=4, all_ok=true), --w42-selftest PASS & 6-binary ELF ${w42_t4_bytes} B <= 4.000 MiB"
else
    fail "Check 96b: Wave 42 Team 4 live status/selftest or 4.000 MiB cap failed (status_rc=${w42_t4_status_rc} st_rc=${w42_t4_st_rc} bytes=${w42_t4_bytes} json='${w42_t4_json}')"
fi
```

## 3. `scripts/kira-qa-suite.sh` — `test_w42_t4_ai_stack.c` & Live QA Integration

Insert inside the `for t in ...` test loop (after `test_w42_t3_io_android_vm`, before `else`):

```bash
    elif [[ "$base" == "test_w42_t4_ai_stack" ]]; then
        run_check "unit:tests/${base}.c" bash -c "cd '$ROOT_DIR' && gcc -std=c11 -O2 -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$ROOT_DIR/src/ai/kira_w42_capgate.c' '$ROOT_DIR/src/ai/kira_w42_stream_ux.c' '$ROOT_DIR/src/ai/kira_w42_graph_bm25.c' '$ROOT_DIR/src/ai/kira_w42_bitpack158.c' '$ROOT_DIR/src/ai/kira_t4_w42_wiring.c' '$t' -lm -o '$bin' && '$bin'"
```

Append live `kira-ai` Wave 42 Team 4 checks immediately after `done` (before the QA Summary banner):

```bash
run_check "w42-t4: kira-ai --w42-status --json" bash -c '
    set -euo pipefail
    out="$("$1/build/kira-ai" --w42-status --json)"
    printf "%s\n" "$out" | grep -qE "\"wave\"[[:space:]]*:[[:space:]]*42"
    printf "%s\n" "$out" | grep -qE "\"team\"[[:space:]]*:[[:space:]]*4"
    printf "%s\n" "$out" | grep -qE "\"all_ok\"[[:space:]]*:[[:space:]]*true"
' _ "$ROOT_DIR"

run_check "w42-t4: kira-ai --w42-selftest" "$ROOT_DIR/build/kira-ai" --w42-selftest
```
