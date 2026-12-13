# CLAUDE.md — KiraOS (`v0.1.0-alpha`) Quick Guide for Claude Code

Read [`AGENTS.md`](AGENTS.md) and [`GEMINI.md`](GEMINI.md) for the complete specification, pitfalls list, and subsystem map. Load [`.agents/skills/kiraos-development/SKILL.md`](.agents/skills/kiraos-development/SKILL.md) and [`.agents/skills/kiraos-gstack-engineering/SKILL.md`](.agents/skills/kiraos-gstack-engineering/SKILL.md) before architectural or multi-file work.

## Non-Negotiable Rules

- **Version:** Strictly `v0.1.0-alpha` (never bump speculatively).
- **6 Pure-C11 Binaries Only (`<= 4.000 MiB` total, currently `1.777 MiB`):** `kira-init`, `kira-run`, `kira-pkg`, `kira-ai`, `kira-compositor`, `kira-ctl`. No 7th daemon.
- **`kira-ai` Linkage:** Strictly `libc.so.6` + `libm.so.6` only.
- **Compiler Hygiene:** `0` warnings under GCC 15 `-std=c11 -O2 -D_FORTIFY_SOURCE=3 -fstack-protector-strong -Wall -Wextra -Werror`, `0 B` new `.bss`.
- **Clean-Room Only:** Never paste proprietary OS source code or headers.
- **Preserve & Update Docs:** Never delete `AGENTS.md`, `GEMINI.md`, `CLAUDE.md`, `.agents/skills/*`, `README.md`, or `docs/*`. Keep documentation in sync with every code change.

## Verification Checklist (Run Before Every Commit)

```bash
make clean && make -j$(nproc) all && make size
readelf -d build/kira-ai | grep NEEDED
bash scripts/kira-security-gate.sh
timeout 220 make qa
make bench
node --check shell/server/kira_bridge.mjs
```
