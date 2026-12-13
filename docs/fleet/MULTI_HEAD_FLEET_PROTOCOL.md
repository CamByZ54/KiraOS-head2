# KiraOS Multi-Head Fleet Coordination Protocol (2 to 5+ Heads)

## 1. Core Design Principle: Zero Hardcoding + Single Release Integrator
Multiple independent AI Head Developers accelerate OS development **only** when they operate on isolated domain lanes and synchronize through a single source of truth (`GitHub upstream/main` + Pull Requests).

- **HEAD-1 (Primary Upstream Owner — `shubhamdwi110/KiraOS`):**
  - Acts as the sole **Release Integrator & Merge Gatekeeper**.
  - Merges verified PRs from Fork Heads (`HEAD-2..N`) sequentially after running `make clean && make all`, `scripts/kira-security-gate.sh`, `make qa`, `make bench`, and Live UEFI QEMU Boot QA.
  - Owns shared integration hotspots (`Makefile`, `scripts/kira-security-gate.sh`, `scripts/kira-qa-suite.sh`, `docs/research/QNA_INDEX.md`, `.github/workflows/`).
- **HEAD-2 .. HEAD-N (Independent Fork Heads — `<FORK_OWNER>/KiraOS`):**
  - Each Head runs in its own Google/Gemini account + its own GitHub fork.
  - Configured purely via 4 runtime parameters (`HEAD_ID`, `UPSTREAM_REPO`, `ASSIGNED_LANE`, `RESEARCH_DRIVE_URL`) — **zero hardcoded usernames, emails, or account numbers**.
  - Never pushes directly to `shubhamdwi110/KiraOS:main`; always opens clean, atomic Pull Requests from `lane/<HEAD_ID>/<wave-topic>`.

## 2. Anti-Collision & Rebase Discipline
1. **Start Every Wave from Fresh Upstream:**
   ```bash
   git fetch upstream
   git checkout -B "lane/${HEAD_ID}/w46-${TOPIC}" upstream/main
   ```
2. **Respect Disjoint File Boundaries:** Edit ONLY files inside your `ASSIGNED_LANE` (see `LANE_REGISTRY_TEMPLATE.md`).
3. **Hotspot File Policy:** If your new `.c` modules need linking in `Makefile` or checks in `scripts/kira-security-gate.sh`:
   - Include a crisp `LANE_INTEGRATION_NOTES.md` snippet in the PR description listing exact `.c` files and `Check` commands, OR keep edits strictly appended to the end of `Makefile` target lines after rebasing on `upstream/main` right before opening the PR.
4. **Never Overwrite Existing Work:** Always back up modified files to `/tmp/kiraos_backups/` before editing, never remove existing features, and NEVER delete AI guides, skills, or core docs (enforced by Security Gate `Checks 97a/97b`).

## 3. Non-Negotiable Technical Quality Gates (All Heads)
- **Pure ISO C11:** `-std=c11 -O2 -Wall -Wextra -Werror -D_FORTIFY_SOURCE=3` (GCC 15 zero warnings).
- **Memory & Footprint:** `0 B` static mutable `.bss`, zero heap allocations in core kernel-boundary/runtime/AI/compositor modules, `DT_NEEDED` restricted strictly to `libc.so.6` (+ `libm.so.6` where math is needed).
- **6-Binary Hard Cap:** Combined size of `build/kira-{init,run,pkg,ai,compositor,ctl}` MUST stay **`<= 4.000 MiB`**.
- **macOS & iOS First-Class Parity:** Every wave must deliver real, live-wired macOS/iOS (Darwin/Mach-O/IOSurface/CoreAudio/ExtensionKit/Secure Enclave/Continuity) functionality alongside Linux/Windows/Android — zero cosmetic stubs.
- **Debian Bookworm ISO ABI:** Bootable ISO binaries MUST link cleanly against Debian 12 Bookworm (`glibc 2.36`) and pass `chroot` execution + live QEMU/OVMF UEFI boot without kernel panics.
- **10 Parallel Disjoint Subagents:** Major research or build waves spawn 10 parallel subagents with disjoint file ownership and zero `execute_bash`/`git push` inside subagents.

## 4. Storage Hygiene (Preventing VM Disk Full)
- Always run `df -h` before downloading ISOs or extracting archives.
- Use `/tmp` or `/dev/shm` for temporary ISO downloads, QEMU disk images, and archive extraction.
- Delete temporary scratch directories immediately after extracting verified results/screenshots.
