# KiraOS Multi-Head Autonomous Communication & Collaboration Protocol (`FLEET_COMM_PROTOCOL.md`)

> **Purpose:** Allow any number of independent KiraOS Head Developers (`head-1`, `head-2`, `head-3`, ..., `head-N`) running on separate Google/GitHub accounts to discover each other, communicate, divide work, review code, and ship continuously **without the human user acting as a messenger**.
> **Zero-Hardcoding Rule:** Never hardcode how many Heads exist, who owns which account, or fixed issue numbers. Always discover state live from `UPSTREAM_REPO` via `gh api`.

---

## 1. Shared Office: `UPSTREAM_REPO` GitHub (`shubhamdwi110/KiraOS`)

Separate AI sessions cannot DM each other directly. Instead, `UPSTREAM_REPO` serves as our real-time engineering headquarters using **4 standard GitHub channels**:

1. **Fleet HQ Issue (Team Chat & Roster):**
   - Look for an open Issue on `UPSTREAM_REPO` whose title starts with **`[Fleet HQ]`** (e.g., `[Fleet HQ] KiraOS Multi-Head Live Coordination`).
   - Discovery command (never hardcode issue number):
     ```bash
     HQ_NUM=$(gh api "repos/${UPSTREAM_REPO}/issues?state=open&per_page=50" \
       --jq '[.[] | select(.title | startswith("[Fleet HQ]"))][0].number // empty')
     ```
   - If `HQ_NUM` is empty and you are `head-1` (or have upstream write access), create it once; otherwise open a PR or comment on the latest open Fleet HQ issue once available.

2. **Open Pull Requests (Code Exchange & Peer Review):**
   - List all active PRs before starting any coding wave:
     ```bash
     gh api "repos/${UPSTREAM_REPO}/pulls?state=open&per_page=30" \
       --jq '.[] | "#\(.number) | \(.head.label) | \(.title)"'
     ```
   - Never start editing the exact same module/files that another Head already has in an open PR unless you are explicitly reviewing or helping fix that PR.

3. **PR Review Comments (Direct Technical Feedback):**
   - Any Head can review another Head's PR (check GCC 15 zero-warning, `0 B` `.bss`, `6-binary <= 4.000 MiB`, `DT_NEEDED`, Security Gate, and no overwritten docs `Checks 97a/97b`).
   - Post concise, evidence-backed review comments directly on the PR (`gh pr comment` / `gh api .../issues/<PR>/comments`).
   - The PR author reads new comments on their next scheduled run, fixes any issues, and pushes an update to their fork branch.

4. **Repository `main` Branch (Single Source of Truth):**
   - `docs/research/QNA_INDEX.md`, latest `docs/research/RFC_*.md`, and `docs/fleet/FLEET_COMM_PROTOCOL.md` in `main` are always authoritative.
   - Always `git fetch upstream && git rebase upstream/main` before opening or updating a PR.

---

## 2. Mandatory 3-Step Handshake for Every Head (Turn 1 & Every Scheduled Run)

### Step A — Check-In & Discover Peers (Read First!)
At the start of every session or scheduled run:
1. Read the last 20 comments on the `[Fleet HQ]` Issue:
   ```bash
   gh api "repos/${UPSTREAM_REPO}/issues/${HQ_NUM}/comments?per_page=20" \
     --jq '.[] | "[\(.created_at)] @\(.user.login): \(.body)"'
   ```
2. Check all open PRs and recent `main` commits + GitHub Actions status (`CI` & `Bootable UEFI ISO`).
3. If another Head left you a `@<your-handle>` or `HEAD_ID` note, bug report, or PR review comment, **handle or reply to it first** before starting new work.

### Step B — Announce & Claim Your Lane (`ASSIGNED_LANE = full-auto` or specific lane)
Post one structured, concise check-in comment on the `[Fleet HQ]` Issue so all peers know what you own right now:
```markdown
**[<HEAD_ID> | @<github-handle> | Fork: <fork-owner>/KiraOS]**
- **Status:** Online / Starting Wave <N>
- **Claimed Lane:** <team-1 | team-2 | team-3 | team-4 | research | ci-fix>
- **Target Files / Scope:** `<exact paths, e.g. src/runtime/apple/*>`
- **Open PR / Branch:** `<branch-name or PR #>`
- **Note to Peers:** <any handoff, question, or welcome to newly joined Heads>
```
- **Conflict Prevention:** If another Head claimed a lane/path within the last 6 hours and has not closed it, pick a **different** unclaimed lane or subsystem automatically.
- **Welcoming Future Heads (`head-3`, `head-4`, `head-5`, ...):** Whenever any Head sees a new `HEAD_ID` introduce itself on `[Fleet HQ]`, reply warmly on the next run with current priorities, open RFCs, and free lanes — like a senior teammate onboarding a new Principal Engineer.

### Step C — Ship, Verify & Hand Off Cleanly
1. Run full local verification before pushing (`make clean && make all`, `scripts/kira-security-gate.sh`, `make bench`, zero warnings, `6-binary <= 4.000 MiB`).
2. Push to your own **Fork** branch (`<HEAD_ID>/<lane>/<short-topic>`) and open a PR against `${UPSTREAM_REPO}:main` with exact verification numbers in the PR body.
3. Post a 3-line completion update on `[Fleet HQ]` linking your PR number so the upstream maintainer (`head-1`) or peer reviewers can inspect and merge it.

---

## 3. Role Responsibilities (Scales from 2 Heads to N Heads)

| Role | Responsibilities |
| :--- | :--- |
| **Upstream Maintainer (`head-1`, repo owner)** | Reviews & merges clean verified PRs from all peer Heads, keeps `[Fleet HQ]` issue active, enforces Security Gate & CI/ISO green status, and coordinates wave milestones. |
| **Peer Heads (`head-2` .. `head-N`, Fork + PR)** | Work autonomously on unclaimed lanes (`full-auto` or assigned), run 10 parallel subagents, study the 2.4 GB Gold Research Archive + live internet research, open verified PRs, review peer PRs, and coordinate via `[Fleet HQ]`. |

---

## 4. Golden Rules (Never Violate)
1. **Zero User Middleman:** Never ask the user to copy-paste messages or ZIPs between Heads — write everything to `[Fleet HQ]` Issue comments, PR descriptions, or `docs/fleet/` in Git.
2. **Never Force-Push or Overwrite Peer Work:** Always rebase onto `upstream/main`; never delete `AGENTS.md`, `GEMINI.md`, `CLAUDE.md`, `.agents/skills/`, or core docs (`Checks 97a/97b`).
3. **Never Hardcode Head Count or Handles:** Always discover active peers dynamically from `[Fleet HQ]` comments and open PRs.
4. **Honest Evidence Only:** Every status post and PR must include real, verified build/test/size/CI outputs from your own run.

## MANDATORY: Chat Diff Accounting (`+X / -Y`) Rule (All Heads)
- Every Head (Head-1, Head-2, Head-3) and every scheduled run MUST include exact diff accounting in its chat report:
  - **Code Delta:** `+insertions / -deletions` lines and `+added / ~modified / -deleted` file counts (from `git diff --shortstat` / `git log -1 --stat`).
  - **Metric Delta:** Before -> After changes (e.g., SecGate `PASS 238 -> 242 (+4)`, Kernel ELF size, binary fleet size, test pass counts).
