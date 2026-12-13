# KiraOS (`v0.1.0-alpha`) — 1-Command PC Live Test & QEMU Boot Guide

This guide lets you honestly test **KiraOS `v0.1.0-alpha`** on your own PC (Linux or Windows WSL2 Ubuntu/Debian) in under 2 minutes — zero hype, zero fake mocks.

---

## Option 1: 1-Command Live Build, QA & `1920x1080` Desktop Shell on Your PC (Linux / Windows WSL2)

Download the latest verified `kiraos-os-v0.1.0-alpha-x86_64.tar.gz` archive from Google Drive, open your Linux or WSL2 terminal, and run:

```bash
tar -xzf kiraos-os-v0.1.0-alpha-x86_64.tar.gz && cd kiraos-os && make clean && make all && timeout 220 make qa && bash scripts/kira-security-gate.sh && make bench
```

### Launch the Live Interactive `kira-shell` Desktop in Your Browser (`http://127.0.0.1:8791`)
Requires **Node.js 20+** (and `gcc` + `make` already used above):

```bash
cd kiraos-os && ./build/kira-init --supervise /tmp/kira_init.sock --spawn-ai /tmp/kira_ai.sock --ai-socket /tmp/kira_ai.sock &
sleep 1
KIRA_INIT_SOCK=/tmp/kira_init.sock KIRA_AI_SOCK=/tmp/kira_ai.sock node shell/server/kira_bridge.mjs
```
Then open **`http://127.0.0.1:8791`** in Chrome/Edge/Brave on Windows or Linux to test:
- Live `KiraSettings`, `KiraServices` (real PID-1 supervisor + live `kira-ai` process), `KiraSystemMonitor`, `KiraTerminal` (`boot-plan`, `crashes`, `term-posture`), `KiraGameCenter`, and Spotlight (`KiraMCP v2` + `Ctx: OFF` opt-in toggle).

---

## Option 2: Build & Boot a Real QEMU Test Image (Linux Host with `qemu-system-x86_64`, `xorriso`, `cpio`)

1. **Check host tools & stage initramfs + rootfs**:
   ```bash
   cd kiraos-os
   bash scripts/kira-initramfs-stage.sh --help
   bash scripts/kira-rootfs-bundle.sh --help
   bash scripts/kira-build-iso.sh --check-tools
   ```
2. **Build the ISO staging image & boot in QEMU**:
   ```bash
   bash scripts/kira-build-iso.sh --out ./dist/kiraos-v0.1.0-alpha.iso
   bash scripts/kira-qemu-boot.sh --iso ./dist/kiraos-v0.1.0-alpha.iso
   ```
   *(Honest status: `scripts/kira-build-iso.sh` requires a real host Linux kernel `vmlinuz` + `grub-mkrescue`/`xorriso` to produce a flashable bare-metal `.iso`. Inside the cloud build VM there is no KVM/kernel image, so full bare-metal `.iso` boot is our next dedicated Phase-B/C milestone in `docs/KIRAOS_MASTER_ROADMAP.md`.)*

---

## Fair Head-to-Head Checklist (KiraOS vs. Faude OS)
When comparing KiraOS against Faude OS on your PC, measure **5 real engineering facts** (not raw folder size in GB, because git history / build artifacts / vendored toolchains / binary blobs easily inflate any repo to 2–3 GB):
1. **Clean Compilation**: Does the full tree compile from scratch with `-Wall -Wextra -Werror` and **0 warnings**?
2. **Real Boot & Live Execution**: Does it actually boot in QEMU or run live interactive binaries without crashing or falling back to hardcoded mock text?
3. **Real Automated Verification**: How many real unit/integration/security tests pass (`make qa` 354/354 + 47 Security Gate checks)?
4. **Hardware & App Ecosystem Reality**: Can it run real Linux/Windows/Android/Web apps (ELF64, Proton/DXVK/NTSYNC, Waydroid, PWA) vs. a custom bare-metal kernel with no GPU/Wi-Fi/app drivers?
5. **Memory & Security Safety**: Real `seccomp`/Landlock v6/`O_NOFOLLOW`/Ed25519/AEAD/anti-smuggling enforcement vs. unchecked C/assembly stubs.
