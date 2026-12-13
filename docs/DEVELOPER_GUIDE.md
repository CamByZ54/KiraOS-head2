# KiraOS Developer Onboarding Guide

This guide explains how KiraOS is structured, how to build and test it in 2 minutes, how to add a new C11 feature without breaking CI, and which real-world pitfalls to avoid — so you never have to read thousands of lines of C code just to get oriented.

For AI coding agents (Gemini, Claude Code, Codex, Cursor, Copilot), see [`AGENTS.md`](../AGENTS.md), [`GEMINI.md`](../GEMINI.md), [`CLAUDE.md`](../CLAUDE.md), and [`.agents/skills/`](../.agents/skills/).

## 1. Mental Model: How the 6 Binaries Fit Together

KiraOS has **exactly 6 pure-C11 binaries** (`<= 4.000 MiB` total; currently `1.777 MiB`). Every feature belongs to one of these six:

1. **`kira-init` (`src/init/`)** — Boots the system as PID 1, mounts virtual filesystems, applies cgroups v2 / security policies, and supervises daemons.
2. **`kira-run` (`src/runtime/`)** — Inspects any app (`ELF64`, `.exe`, `.apk`, `.app`, `.ipa`, `.pwa`) and runs or plans it inside Landlock + seccomp-BPF + namespace isolation.
3. **`kira-pkg` (`src/pkg/`)** — Packs, verifies (SHA-256 + Ed25519), installs, and rolls back `.kira` A/B packages.
4. **`kira-ai` (`src/ai/`)** — Local AI inference & tool-gating daemon (`GGUF v3`, `KiraMCP v2`, `CapGate`, `StreamUX`, `GraphBM25`, `BitPack158`). **Must link ONLY `libc.so.6` and `libm.so.6`.**
5. **`kira-compositor` (`src/compositor/`)** — Direct DRM/KMS + Wayland + SDF glassmorphic renderer; pairs with the `1920x1080` HiDPI desktop shell in `shell/`.
6. **`kira-ctl` (`src/ctl/`)** — User-facing CLI for inspecting live status, running audits (`w41-status`, `apple-audit`), and managing OTA/hardware probes.

## 2. Build, Test & Verify Locally

```bash
# Clean build of all 6 binaries + ELF size breakdown
make clean && make -j$(nproc) all && make size

# Verify kira-ai has zero forbidden shared libraries
readelf -d build/kira-ai | grep NEEDED

# Run Security Gate (static + live checks)
bash scripts/kira-security-gate.sh

# Run full QA suite (unit tests + CLI + shell + ISO script checks)
timeout 220 make qa

# Run micro-benchmarks across all 6 binaries
make bench
```

### Live CLI Probes You Can Run Immediately
```bash
./build/kira-ctl w41-status
./build/kira-run --w42-status --json
./build/kira-run --w42-selftest
./build/kira-ai --w42-status --json
./build/kira-ai --w42-selftest
```

## 3. How to Add a New C11 Module (End-to-End Checklist)

Never add orphan `.c` files or dead stubs. Every new capability must follow all 6 steps:

1. **Header (`include/kira_<feature>.h`):** Keep structs compact, use fixed-width `<stdint.h>` types, avoid global mutable state (`0 B` `.bss`), and document fail-closed error codes (`< 0`).
2. **Implementation (`src/<subsystem>/kira_<feature>.c`):** Compile cleanly with `-std=c11 -O2 -D_FORTIFY_SOURCE=3 -fstack-protector-strong -Wall -Wextra -Werror`.
3. **Wire into `Makefile`:** Add the `.c` file to the owning binary's `*_SRCS` list (never add a 7th binary).
4. **Live CLI / Selftest Wiring:** Expose a deterministic selftest or JSON status check inside the owning binary's `--selftest` or `--*-status` path.
5. **Unit Test (`tests/<subsystem>/test_<feature>.c`):** Test both happy paths and adversarial/boundary inputs (NULL pointers, oversized counts, malformed headers, symlink/entity smuggling).
6. **Security Gate & Docs:** Add a verification check to `scripts/kira-security-gate.sh` and update `README.md`, `docs/architecture/ARCHITECTURE.md`, and `AGENTS.md`/`GEMINI.md` if metrics or CLI flags changed.

## 4. Common Pitfalls (GCC 15, `_FORTIFY_SOURCE=3` & Security)

- **`-Werror=maybe-uninitialized`:** Always zero-initialize stack output buffers (`uint8_t buf[64] = {0};` or `memset(buf, 0, sizeof(buf))`) before calling helpers.
- **`-Werror=unterminated-string-initialization`:** Give fixed char arrays room for the NUL byte (`char tag[16]` for an 8-byte literal, not `char tag[8]`).
- **`realpath()` under `_FORTIFY_SOURCE=3`:** Always pass a `PATH_MAX` (`4096`) destination buffer.
- **Fail-Closed Parsing:** Reject out-of-range counts (e.g., `env_count > MAX`) instead of silently truncating; reject `&` and `<!` in XML/plist entitlement strings; reject FairPlay encrypted Mach-O binaries (`cryptid != 0`).
- **Compositor Bounds:** Layout managers must use `layout.work_area` (excluding Menu Bar and Dock), never raw `(0, 0, fb_w, fb_h)`.
- **Timeouts on Daemons:** Always wrap live daemon/socket tests in `timeout` so an `AF_UNIX` listener never hangs CI.

## 5. Desktop Shell & UEFI ISO Testing

- **Desktop Shell (`shell/`):** Check syntax with `node --check shell/server/kira_bridge.mjs`. Any UI change in `shell/public/{css,js}/` must be visually inspected in a rendered `1920x1080` screenshot for clipping, text overlap, and contrast.
- **Bootable UEFI ISO:** See [`docs/INSTALL_AND_GAMING_GUIDE.md`](INSTALL_AND_GAMING_GUIDE.md) and [`docs/guides/QEMU_AND_LIVE_ISO.md`](guides/QEMU_AND_LIVE_ISO.md) to download the GitHub Actions ISO artifact (`KiraOS-v0.1.0-alpha-x86_64-uefi.iso`) and boot it in VirtualBox, VMware, QEMU, or a real UEFI USB stick.
