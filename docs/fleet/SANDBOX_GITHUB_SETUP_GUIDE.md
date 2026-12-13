# KiraOS Sandbox & Browser-Only GitHub Setup Guide (`SANDBOX_GITHUB_SETUP_GUIDE.md`)

> **Goal:** Let any new KiraOS Head Developer (`head-2`, `head-3`, ..., `head-N`) configure `gh` CLI, Git, Fork/Upstream remotes, and persistent authentication inside a non-root Linux VM sandbox **with zero errors** — requiring the human user to ONLY log into GitHub in the browser once.

---

## 1. Golden Sandbox Rules (Avoid Every Common Container Failure)

1. **Persistent vs. Ephemeral Paths:**
   - `/working_dir/<conversation_id>/` (referred to below as `$WORKSPACE`) is **persistent** across turns/restarts.
   - `/`, `$HOME` (`/home/spark`), `/tmp`, and `/dev/shm` are on container overlays or tmpfs.
   - **CRITICAL:** Store `gh` binary AND `GH_CONFIG_DIR` inside `$WORKSPACE` so your GitHub login and CLI **never vanish**:
     ```bash
     export WORKSPACE="$(pwd)"
     export PATH="$WORKSPACE/.local/bin:$HOME/.local/bin:$PATH"
     export GH_CONFIG_DIR="$WORKSPACE/.gh_config"
     mkdir -p "$WORKSPACE/.local/bin" "$HOME/.local/bin" "$GH_CONFIG_DIR"
     chmod 700 "$GH_CONFIG_DIR"
     ```
2. **Non-Root Privileges:**
   - Passwordless `sudo` works **ONLY** for `apt-get`, `apt`, and `dpkg`.
   - **NEVER** run `sudo pip install`, `sudo npm install`, or modify `/etc` or system certificate stores.
3. **Mandatory HTTP `User-Agent` Header:**
   - Every external HTTP request (`curl`, `wget`, Python `requests`/`urllib`, Node `fetch`) inside `execute_bash` **MUST** pass:
     ```text
     Mozilla/5.0 (compatible; Google-Agent; +https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)
     ```
4. **Storage Hygiene (`/tmp` & `/dev/shm`):**
   - Put temporary ISO downloads, test builds, and scratch files in `/tmp/<task>/` or `/dev/shm/`, and delete them (`rm -rf`) immediately after verification so `/` never fills up.

---

## 2. Step-by-Step Automated Setup (Run by the Head Developer)

### Step 1 — Run `scripts/bootstrap_head_env.sh`
```bash
bash scripts/bootstrap_head_env.sh
```
This installs `gcc`, `make`, `git`, `curl`, `jq`, `python3`, `python3-pil`, `python3-yaml`, `qemu-system-x86`, `ovmf`, `xorriso`, and installs `gh` CLI into `$WORKSPACE/.local/bin/gh` (symlinked to `$HOME/.local/bin/gh`) + persists `PATH` and `GH_CONFIG_DIR` in `~/.bashrc`.

### Step 2 — Browser-Only GitHub Login (Zero Passwords in Chat!)
Check if already authenticated:
```bash
export GH_CONFIG_DIR="$WORKSPACE/.gh_config"
gh auth status
```
If not logged in, start the **GitHub OAuth Device Flow** (non-interactive safe):
1. Launch `gh auth login` in the background (so it prints the one-time 8-character code without blocking forever):
   ```bash
   GH_CONFIG_DIR="$WORKSPACE/.gh_config" \
   gh auth login --hostname github.com --git-protocol https --scopes "repo,workflow,read:org" --web </dev/null
   ```
   *(If `gh auth login --web` prompts for "Press Enter to open...", run it with `printf '\n' | ...` or start it with a short wait and send `\n` via `manage_task` to print the 8-character code and `https://github.com/login/device`.)*
2. **Open `https://github.com/login/device` in the browser** (via `web_browser_agent` so the user can log into their GitHub account in the browser and enter the 8-character code — **NEVER ask for a GitHub password in chat!**).
3. As soon as the user says they have logged in and authorized the device code, verify:
   ```bash
   export GH_CONFIG_DIR="$WORKSPACE/.gh_config"
   gh auth status
   gh auth setup-git
   ```
   Confirm `Logged in to github.com account <MY_LOGIN>` and `Token scopes: 'read:org', 'repo', 'workflow'`.

### Step 3 — Fork `UPSTREAM_REPO`, Clone & Configure Remotes (Zero Hardcoding)
```bash
export GH_CONFIG_DIR="$WORKSPACE/.gh_config"
export UPSTREAM_REPO="${UPSTREAM_REPO:-shubhamdwi110/KiraOS}"
MY_LOGIN="$(gh api user --jq .login)"
MY_ID="$(gh api user --jq .id)"

# 1. Create or reuse your personal fork of UPSTREAM_REPO
gh repo fork "$UPSTREAM_REPO" --clone=false || true

# 2. Clone your fork into persistent workspace
if [[ ! -d "$WORKSPACE/kiraos-os/.git" ]]; then
  git clone "https://github.com/${MY_LOGIN}/KiraOS.git" "$WORKSPACE/kiraos-os"
fi
cd "$WORKSPACE/kiraos-os"

# 3. Wire upstream remote & git identity dynamically
git remote remove upstream 2>/dev/null || true
git remote add upstream "https://github.com/${UPSTREAM_REPO}.git"
git fetch upstream
git config user.name "$MY_LOGIN"
git config user.email "${MY_ID}+${MY_LOGIN}@users.noreply.github.com"

# 4. Sync fork main with upstream/main cleanly
git checkout main
git reset --hard upstream/main
git push origin main --force-with-lease || true
```

### Step 4 — Verify Local Build & Security Gate Before Touching Code
```bash
cd "$WORKSPACE/kiraos-os"
make clean && make all
/bin/bash "$WORKSPACE/kiraos-os/scripts/kira-security-gate.sh"
make bench
```
- **Always run `kira-security-gate.sh` with `/bin/bash`** (never `sh`).
- **Headless Chromium Note:** Inside container sandboxes, headless Chromium may time out due to DBus/zygote restrictions. Verify shell JS with `node --check` and inspect C11 compositor visuals via `./build/kira-compositor --render-ppm` → convert to PNG via Python `PIL` → visually inspect with `view_file`.

---

## 3. Daily Feature Branch, Push & Pull Request Workflow (Zero Merge Conflicts)

1. **Always start from fresh `upstream/main`:**
   ```bash
   export GH_CONFIG_DIR="$WORKSPACE/.gh_config"
   cd "$WORKSPACE/kiraos-os"
   git fetch upstream
   BRANCH="${HEAD_ID}/$(date -u +%Y%m%d-%H%M)-${LANE_SLUG}"
   git checkout -B "$BRANCH" upstream/main
   ```
2. **Check `[Fleet HQ]` Issue & Open PRs first** (see `docs/FLEET_COMM_PROTOCOL.md`) so you never edit files claimed by another active Head.
3. **Build, test, and verify locally** (`0` GCC 15 warnings, `0 B` `.bss`, `6-binary <= 4.000 MiB`, `kira-security-gate.sh` 0 FAIL, `make bench` PASS).
4. **Push ONLY to your Fork (`origin`) and open a Pull Request to `UPSTREAM_REPO`:**
   ```bash
   git add <exact verified files>
   git commit -m "feat(${HEAD_ID}): <concise summary>"
   git push -u origin "$BRANCH"
   gh pr create \
     --repo "$UPSTREAM_REPO" \
     --base main \
     --head "${MY_LOGIN}:${BRANCH}" \
     --title "[${HEAD_ID}] <concise PR title>" \
     --body "<exact build, size, security-gate, and benchmark verification evidence>"
   ```
5. **Post your PR link on the `[Fleet HQ]` Issue** so `head-1` (upstream maintainer) and peer Heads review & merge it automatically.

---

## 4. Troubleshooting Quick Reference

| Symptom | Root Cause | Exact Fix |
| :--- | :--- | :--- |
| `gh: command not found` after restart | `gh` was only in `/tmp` or PATH not exported | Always prefix commands with `export PATH="$WORKSPACE/.local/bin:$HOME/.local/bin:$PATH"` |
| `gh auth status` says "not logged in" after restart | Default `~/.config/gh` lived on ephemeral `/` | Always set `export GH_CONFIG_DIR="$WORKSPACE/.gh_config"` |
| `git push` asks for username/password | Git credential helper not wired to `gh` | Run `GH_CONFIG_DIR="$WORKSPACE/.gh_config" gh auth setup-git` |
| `403` / blocked download in `curl` or Python | Missing Google-Agent `User-Agent` | Pass `-A "Mozilla/5.0 (compatible; Google-Agent; +https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)"` |
| `No space left on device` on `/` | Temp ISO/build files left in `/tmp` | Run `rm -rf /tmp/<scratch>` and check `df -h / /dev/shm .` |
| `Permission denied` on `scripts/kira-security-gate.sh` | Missing exec bit or `sh` invoked | Run `/bin/bash "$WORKSPACE/kiraos-os/scripts/kira-security-gate.sh"` |
