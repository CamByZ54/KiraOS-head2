#!/usr/bin/env bash
# kira-audit-reachability.sh — Live vs Ghost-Linked C Module Reachability Auditor
# KiraOS v0.1.0-alpha (Team 1 / RFC-W39 S6 & S8)
#
# Parses each binary target in Makefile, extracts public `kira_*` functions
# (falling back to non-kira public functions such as `main`/`fb_*` when a TU
# defines no `kira_*` symbols), and checks via `nm -n` whether at least one
# symbol from that module survived `-Wl,--gc-sections` in the compiled binary.

set -euo pipefail
unset BASH_ENV ENV

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MAKEFILE="$ROOT_DIR/Makefile"
STRICT=0
GHOSTS_ONLY=0
FILTER_BINARY=""

DEFAULT_TARGETS=(
    "build/kira-init"
    "build/kira-run"
    "build/kira-pkg"
    "build/kira-ai"
    "build/kira-compositor"
    "build/kira-ctl"
)

usage() {
    cat <<'EOF'
Usage: kira-audit-reachability.sh [OPTIONS]

Audits KiraOS binaries to detect LIVE vs GHOST-LINKED C modules after
`-ffunction-sections -fdata-sections -Wl,--gc-sections`.

Options:
  --strict            Exit non-zero (1) if any GHOST-LINKED or missing module is found
  --ghosts-only       Only print GHOST-LINKED / error rows in per-binary tables
  --binary <target>   Audit only one Makefile target (e.g. build/kira-init)
  --makefile <path>   Path to Makefile (default: <repo>/Makefile)
  -h, --help          Show this help message

Exit codes:
  0  Audit completed (and zero ghost-linked modules if --strict)
  1  --strict mode failed due to ghost-linked or missing source modules
  2  Missing prerequisite (Makefile, nm, or unbuilt target binary)
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --strict)
            STRICT=1
            shift
            ;;
        --ghosts-only)
            GHOSTS_ONLY=1
            shift
            ;;
        --binary|--target)
            if [[ $# -lt 2 ]]; then
                printf 'ERROR: %s requires a target argument\n' "$1" >&2
                exit 2
            fi
            FILTER_BINARY="$2"
            shift 2
            ;;
        --makefile)
            if [[ $# -lt 2 ]]; then
                printf 'ERROR: --makefile requires a path argument\n' "$1" >&2
                exit 2
            fi
            MAKEFILE="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            printf 'ERROR: Unknown option: %s\n' "$1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if ! command -v nm >/dev/null 2>&1; then
    printf 'ERROR: `nm` is required but not found in PATH\n' >&2
    exit 2
fi

if [[ ! -f "$MAKEFILE" ]]; then
    printf 'ERROR: Makefile not found: %s\n' "$MAKEFILE" >&2
    exit 2
fi

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/kira_reach_audit_XXXXXX")"
cleanup() {
    rm -rf "${TMP_DIR:-}"
}
trap cleanup EXIT INT TERM

# Extract ordered, deduplicated .c dependencies for a Makefile binary target.
# Supports both single-line and backslash-continued Makefile rules.
extract_target_sources() {
    local target="$1"
    awk -v target="$target" '
        {
            sub(/\r$/, "")
            if (buf != "") {
                line = buf " " $0
                buf = ""
            } else {
                line = $0
            }
            if (line ~ /\\[[:space:]]*$/) {
                sub(/\\[[:space:]]*$/, "", line)
                buf = line
                next
            }
            if (index(line, target ":") == 1) {
                deps = substr(line, length(target) + 2)
                n = split(deps, arr, /[[:space:]]+/)
                for (i = 1; i <= n; i++) {
                    if (arr[i] ~ /\.c$/ && !(arr[i] in seen)) {
                        seen[arr[i]] = 1
                        print arr[i]
                    }
                }
            }
        }
        END {
            if (buf != "" && index(buf, target ":") == 1) {
                deps = substr(buf, length(target) + 2)
                n = split(deps, arr, /[[:space:]]+/)
                for (i = 1; i <= n; i++) {
                    if (arr[i] ~ /\.c$/ && !(arr[i] in seen)) {
                        seen[arr[i]] = 1
                        print arr[i]
                    }
                }
            }
        }
    ' "$MAKEFILE"
}

# Extract non-static, non-extern public C function definitions from a .c file.
# Strips comments and string/char literals, tracks top-level brace depth with
# column-0 closing-brace recovery, and ignores forward prototypes ending in `;`.
extract_public_funcs() {
    local src_file="$1"
    awk '
        BEGIN {
            in_comment = 0
            depth = 0
            decl = ""
        }
        {
            line = $0
            sub(/\r$/, "", line)

            # Strip block comments (including multi-line) and // line comments
            out = ""
            len = length(line)
            i = 1
            in_str = 0
            str_ch = ""
            while (i <= len) {
                ch = substr(line, i, 1)
                nxt = (i < len) ? substr(line, i + 1, 1) : ""
                if (in_comment) {
                    if (ch == "*" && nxt == "/") {
                        in_comment = 0
                        i += 2
                    } else {
                        i++
                    }
                } else if (in_str) {
                    if (ch == "\\") {
                        i += 2
                    } else if (ch == str_ch) {
                        in_str = 0
                        i++
                    } else {
                        i++
                    }
                } else {
                    if (ch == "/" && nxt == "*") {
                        in_comment = 1
                        out = out " "
                        i += 2
                    } else if (ch == "/" && nxt == "/") {
                        break
                    } else if (ch == "\"" || ch == "\047") {
                        in_str = 1
                        str_ch = ch
                        i++
                    } else {
                        out = out ch
                        i++
                    }
                }
            }

            # Skip preprocessor directives at top level
            if (depth == 0 && out ~ /^[[:space:]]*#/) {
                next
            }

            # Self-heal brace depth on column-0 closing brace
            if (out ~ /^}/ && depth > 0) {
                depth = 0
                decl = ""
                next
            }

            olen = length(out)
            for (i = 1; i <= olen; i++) {
                c = substr(out, i, 1)
                if (depth == 0) {
                    if (c == ";") {
                        decl = ""
                    } else if (c == "{") {
                        cand = decl
                        decl = ""
                        depth = 1

                        # Remove __attribute__((...)) annotations if present
                        gsub(/__attribute__[[:space:]]*\(\([^)]*\)\)/, " ", cand)

                        # Function definitions must contain ( and ) and not be struct/enum/union/array init
                        p = index(cand, "(")
                        if (p > 1 && index(cand, ")") > p) {
                            prefix = substr(cand, 1, p - 1)
                            # Reject static, extern, typedef, or assignment-initialized objects
                            if (prefix !~ /(^|[^A-Za-z0-9_])(static|extern|typedef)([^A-Za-z0-9_]|$)/ &&
                                prefix !~ /=/) {
                                # Trim trailing whitespace and pointer stars around name
                                sub(/[[:space:]]+$/, "", prefix)
                                if (match(prefix, /[A-Za-z_][A-Za-z0-9_]*$/)) {
                                    fn = substr(prefix, RSTART, RLENGTH)
                                    if (fn != "if" && fn != "for" && fn != "while" &&
                                        fn != "switch" && fn != "sizeof" && fn != "return" &&
                                        !(fn in seen_fn)) {
                                        seen_fn[fn] = 1
                                        print fn
                                    }
                                }
                            }
                        }
                    } else {
                        decl = decl c
                    }
                } else {
                    if (c == "{") {
                        depth++
                    } else if (c == "}") {
                        depth--
                        if (depth < 0) {
                            depth = 0
                        }
                    }
                }
            }
            if (depth == 0 && decl != "") {
                decl = decl " "
            }
        }
    ' "$src_file"
}

# Extract defined text symbols that survived `-Wl,--gc-sections` via `nm -n`.
# Normalizes GCC optimization clone suffixes (.isra.0, .constprop.0, .part.0, .cold).
extract_binary_symbols() {
    local bin_path="$1"
    local out_file="$2"
    nm -n "$bin_path" 2>/dev/null | awk '
        NF == 3 && ($2 == "T" || $2 == "t" || $2 == "W" || $2 == "w") {
            sym = $3
            sub(/\.(part|isra|constprop|cold)\..*$/, "", sym)
            sub(/\.cold$/, "", sym)
            print sym
        }
    ' | sort -u > "$out_file"
}

TARGETS=()
if [[ -n "$FILTER_BINARY" ]]; then
    TARGETS=("$FILTER_BINARY")
else
    TARGETS=("${DEFAULT_TARGETS[@]}")
fi

MODE_LABEL="NORMAL"
if [[ "$STRICT" -eq 1 ]]; then
    MODE_LABEL="STRICT"
fi

printf '====================================================================================\n'
printf ' KiraOS v0.1.0-alpha — Live Reachability Auditor (nm -n vs Makefile)\n'
printf ' Workspace : %s\n' "$ROOT_DIR"
printf ' Makefile  : %s\n' "$MAKEFILE"
printf ' Mode      : %s\n' "$MODE_LABEL"
printf '====================================================================================\n'

TOTAL_BINS=0
MISSING_BINS=0
TOTAL_MODULES=0
TOTAL_LIVE=0
TOTAL_GHOST=0
TOTAL_MISSING_SRC=0
TOTAL_NO_PUB=0

for target in "${TARGETS[@]}"; do
    bin_path="$ROOT_DIR/$target"
    if [[ ! -f "$bin_path" ]]; then
        printf '\n[ERROR] Target binary missing: %s (run `make all` first)\n' "$target" >&2
        MISSING_BINS=$((MISSING_BINS + 1))
        continue
    fi

    TOTAL_BINS=$((TOTAL_BINS + 1))
    sym_file="$TMP_DIR/$(basename "$target").syms"
    extract_binary_symbols "$bin_path" "$sym_file"
    sym_count="$(wc -l < "$sym_file" | tr -d ' ')"

    if [[ "$sym_count" -eq 0 ]]; then
        printf '\n[ERROR] No defined text symbols found in %s (binary may be stripped)\n' "$target" >&2
        MISSING_BINS=$((MISSING_BINS + 1))
        continue
    fi

    mapfile -t src_list < <(extract_target_sources "$target")
    if [[ "${#src_list[@]}" -eq 0 ]]; then
        printf '\n[WARN] No .c dependencies parsed for target %s in %s\n' "$target" "$MAKEFILE" >&2
        continue
    fi

    bin_total=0
    bin_live=0
    bin_ghost=0
    bin_missing=0
    bin_nopub=0

    printf '\nTarget: %s (%d linked .c modules, %s defined text symbols)\n' \
        "$target" "${#src_list[@]}" "$sym_count"
    printf ' %-44s | %-12s | %-9s | %s\n' "MODULE" "STATUS" "LIVE/PUB" "SAMPLE LIVE SYMBOL"
    printf ' %-44s-+-%-12s-+-%-9s-+-%s\n' \
        "--------------------------------------------" \
        "------------" \
        "---------" \
        "------------------------------"

    for rel_src in "${src_list[@]}"; do
        src_path="$ROOT_DIR/$rel_src"
        bin_total=$((bin_total + 1))
        TOTAL_MODULES=$((TOTAL_MODULES + 1))

        if [[ ! -f "$src_path" ]]; then
            bin_missing=$((bin_missing + 1))
            TOTAL_MISSING_SRC=$((TOTAL_MISSING_SRC + 1))
            printf ' %-44s | %-12s | %-9s | %s\n' "$rel_src" "MISSING-SRC" "0/0" "-"
            continue
        fi

        all_pub="$(extract_public_funcs "$src_path")"
        kira_pub="$(printf '%s\n' "$all_pub" | awk '/^kira_/ { print }')"

        check_list=""
        scope_note=""
        if [[ -n "$kira_pub" ]]; then
            check_list="$kira_pub"
        elif [[ -n "$all_pub" ]]; then
            check_list="$all_pub"
            scope_note=" (non-kira)"
        fi

        if [[ -z "$check_list" ]]; then
            bin_nopub=$((bin_nopub + 1))
            TOTAL_NO_PUB=$((TOTAL_NO_PUB + 1))
            if [[ "$GHOSTS_ONLY" -eq 0 ]]; then
                printf ' %-44s | %-12s | %-9s | %s\n' "$rel_src" "NO-PUB-SYMS" "0/0" "-"
            fi
            continue
        fi

        pub_count="$(printf '%s\n' "$check_list" | wc -l | tr -d ' ')"
        matched_syms="$(printf '%s\n' "$check_list" | awk 'NR==FNR { live[$0]=1; next } ($0 in live) { print }' "$sym_file" -)"

        if [[ -n "$matched_syms" ]]; then
            live_count="$(printf '%s\n' "$matched_syms" | wc -l | tr -d ' ')"
            sample_sym="$(printf '%s\n' "$matched_syms" | head -n 1)"
            bin_live=$((bin_live + 1))
            TOTAL_LIVE=$((TOTAL_LIVE + 1))
            if [[ "$GHOSTS_ONLY" -eq 0 ]]; then
                printf ' %-44s | %-12s | %3s/%-5s | %s%s\n' \
                    "$rel_src" "LIVE" "$live_count" "$pub_count" "$sample_sym" "$scope_note"
            fi
        else
            bin_ghost=$((bin_ghost + 1))
            TOTAL_GHOST=$((TOTAL_GHOST + 1))
            first_pub="$(printf '%s\n' "$check_list" | head -n 1)"
            printf ' %-44s | %-12s | %3s/%-5s | (stripped; e.g. %s)\n' \
                "$rel_src" "GHOST-LINKED" "0" "$pub_count" "$first_pub"
        fi
    done

    bin_pct="$(awk -v l="$bin_live" -v t="$bin_total" 'BEGIN { if (t > 0) printf "%.1f", (l * 100.0) / t; else printf "0.0" }')"
    printf ' Summary [%s]: %d total | %d LIVE (%s%%) | %d GHOST-LINKED' \
        "$target" "$bin_total" "$bin_live" "$bin_pct" "$bin_ghost"
    if [[ "$bin_missing" -gt 0 ]]; then
        printf ' | %d MISSING-SRC' "$bin_missing"
    fi
    if [[ "$bin_nopub" -gt 0 ]]; then
        printf ' | %d NO-PUB-SYMS' "$bin_nopub"
    fi
    printf '\n'
done

overall_pct="$(awk -v l="$TOTAL_LIVE" -v t="$TOTAL_MODULES" 'BEGIN { if (t > 0) printf "%.1f", (l * 100.0) / t; else printf "0.0" }')"
ghost_pct="$(awk -v g="$TOTAL_GHOST" -v t="$TOTAL_MODULES" 'BEGIN { if (t > 0) printf "%.1f", (g * 100.0) / t; else printf "0.0" }')"

printf '\n====================================================================================\n'
printf ' Overall Reachability Summary\n'
printf '   Binaries audited : %d / %d (missing/stripped: %d)\n' "$TOTAL_BINS" "${#TARGETS[@]}" "$MISSING_BINS"
printf '   Modules checked  : %d\n' "$TOTAL_MODULES"
printf '   LIVE             : %d (%s%%)\n' "$TOTAL_LIVE" "$overall_pct"
printf '   GHOST-LINKED     : %d (%s%%)\n' "$TOTAL_GHOST" "$ghost_pct"
if [[ "$TOTAL_MISSING_SRC" -gt 0 ]]; then
    printf '   MISSING-SRC      : %d\n' "$TOTAL_MISSING_SRC"
fi
if [[ "$TOTAL_NO_PUB" -gt 0 ]]; then
    printf '   NO-PUB-SYMS      : %d\n' "$TOTAL_NO_PUB"
fi
printf '====================================================================================\n'

if [[ "$MISSING_BINS" -gt 0 ]]; then
    exit 2
fi

if [[ "$STRICT" -eq 1 ]] && [[ "$TOTAL_GHOST" -gt 0 || "$TOTAL_MISSING_SRC" -gt 0 ]]; then
    printf 'STRICT AUDIT FAILED: %d ghost-linked and %d missing source module(s) detected.\n' \
        "$TOTAL_GHOST" "$TOTAL_MISSING_SRC" >&2
    exit 1
fi

exit 0
