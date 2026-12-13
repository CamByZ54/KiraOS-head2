# KiraOS GitHub Normal-Developer Anti-Suspension Policy

All KiraOS Heads (`Head-1: @shubhamdwi110`, `Head-2: @CamByZ54`, `Head-3: @rajusaidewala`, and future Heads) **must** operate GitHub strictly like a normal human software developer. Automated bot-like API bursts trigger GitHub anti-abuse/spam suspension.

## Mandatory Rules

1. **Zero Rapid-Fire API Polling Loops**
   - Never run `while true` loops or tight timers calling `gh api`, `gh pr`, or `gh issue`.
   - Check `[Fleet HQ]` and open PRs **at most once** at the start of a real engineering session.

2. **Batched Commits, Single Clean Pushes**
   - Combine related changes into 1–2 well-structured commits after local `make clean && make all`, `scripts/kira-security-gate.sh`, `make qa`, and `make bench` pass.
   - Push once per completed milestone/PR — never push dozens of micro-commits in minutes.

3. **Calm, Human-Cadence Issue & PR Comments**
   - Post at most **1 concise status or review comment** per PR or `[Fleet HQ]` check-in after real engineering work is completed.
   - Never post repetitive heartbeat spam, empty pings, or back-and-forth chatter loops between Heads.

4. **Clean Account & Credential Isolation**
   - Each Head uses its own dedicated GitHub account (`origin` = personal fork, `upstream` = `https://github.com/shubhamdwi110/KiraOS.git`).
   - Head-1 (`@shubhamdwi110`) owns `shubhamdwi110/KiraOS` and reviews/merges peer PRs after CI/local verification.

5. **Safe Fallback on Rate Limit or Auth Error**
   - If GitHub ever returns `HTTP 403` / `429` / secondary rate limit, **stop all GitHub calls immediately**, keep all work safely committed locally, and alert the user once. Never retry in a loop.
