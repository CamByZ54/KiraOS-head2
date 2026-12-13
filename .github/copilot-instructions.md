# GitHub Copilot Instructions — KiraOS (`v0.1.0-alpha`)

Follow [`AGENTS.md`](../AGENTS.md) and [`GEMINI.md`](../GEMINI.md) for all contributions to KiraOS.

## Hard Constraints
- **6 Pure-C11 Binaries (`<= 4.000 MiB` total):** `kira-init`, `kira-run`, `kira-pkg`, `kira-ai`, `kira-compositor`, `kira-ctl`. Do not create a 7th binary.
- **`kira-ai` Dependencies:** Strictly `libc.so.6` and `libm.so.6` (no external libraries).
- **Compiler Flags:** Must build with `0` warnings under GCC 15 `-std=c11 -O2 -D_FORTIFY_SOURCE=3 -fstack-protector-strong -Wall -Wextra -Werror`.
- **Safety Patterns:** Always zero-initialize stack output buffers, use `PATH_MAX` with `realpath()`, enforce `O_NOFOLLOW`, fail closed on cap/env/entitlement limits, and never add dead stubs.
- **Verification:** Run `make clean && make -j$(nproc) all && make size`, `bash scripts/kira-security-gate.sh`, `timeout 220 make qa`, and `make bench`.
- **Docs Preservation:** Never delete `AGENTS.md`, `GEMINI.md`, `CLAUDE.md`, `.agents/skills/*`, `README.md`, or `docs/*`; update docs whenever architecture or telemetry changes.
