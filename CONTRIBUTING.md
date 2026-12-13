# Contributing to KiraOS

Thank you for your interest in contributing to **KiraOS**. We run an evidence-driven, zero-bloat systems engineering workflow adapted from our **gstack engineering discipline**. The goal is simple: every pull request should strengthen a real user-facing path, integrate cleanly with battle-tested open-source infrastructure, and ship with verbatim verification evidence.

---

## Engineering Workflow (gstack Discipline)

### 1. Office Hours Design Check (Before Writing Code)

Before proposing a new C11 subsystem or major change, open a GitHub Discussion or Issue and answer three pushback questions:

1. **Does a battle-tested open-source component already solve this better?**
   KiraOS leans on the Linux kernel, Mesa/Vulkan, Proton/DXVK, Waydroid, PipeWire, and `llama.cpp` rather than reinventing commodity plumbing. If an existing OSS layer handles it cleanly, integrate it instead of writing another standalone clone.
2. **Does this improve an actual user-facing path?**
   Prioritize real booting, live DRM/KMS display output, Wayland client compatibility, running real Linux/Windows/Android apps, live `AF_UNIX` IPC, `kira-ctl` ergonomics, or real security enforcement (`seccomp-BPF`, Landlock, `dm-verity`).
3. **Is it wired end-to-end?**
   Avoid isolated stubs that only exist in unit tests. New capabilities should be wired into one of the core binaries (`kira-init`, `kira-run`, `kira-pkg`, `kira-ai`, `kira-compositor`, or `kira-ctl`) or live scripts.

### 2. Strict C11 Zero-Warning Bar

All C code in KiraOS must compile cleanly with zero warnings under:

```text
gcc -std=c11 -O2 -Wall -Wextra -Werror -Iinclude
```

- **Zero unnecessary third-party link dependencies:** Core binaries link only against standard `libc` and Linux UAPI headers (plus `-lm` for `kira-ai` and `kira-compositor`). Do not add links to OpenSSL, libdbus, libsystemd, GTK, Qt, or Python.
- **No compiler warning suppressions** unless strictly justified and documented inline.
- **Safety guardrails:** Wrap long-running daemons or compositor runs in `timeout` during testing so background `AF_UNIX` sockets never hang CI or local shells. Never commit credentials, local tokens, or destructive default flags in scripts.

### 3. Unit Tests, QA & Benchmarks

Every new or modified subsystem must include or update its corresponding standalone unit test in `tests/test_<module>.c`.

Before opening a pull request, run the full verification suite locally from `kiraos-os/`:

```bash
# Clean build of all binaries with -Werror
make clean && make -j"$(nproc)" all

# Full QA suite (script syntax checks, --dry-run installer, daemon selftests, and all C11 unit tests)
make qa

# Safe userland benchmark suite (verify no major regressions)
make bench
```

- **`make qa` must pass with 0 failures and 0 skips.**
- If your change touches `kira-compositor`, Silk-Aurora rendering, or Wayland presentation, also render a headless frame (`./build/kira-compositor --render-ppm /tmp/kira_frame.ppm`) and visually verify the output.

### 4. Adversarial Self-Review Checklist

Before requesting review, audit your diff like a skeptical systems maintainer:

- **Memory safety:** Are all `malloc`/`calloc`/`realloc` calls checked? Are string copies NUL-terminated without off-by-one errors? Are buffer-length calculations safe against integer overflow?
- **Resource hygiene:** Are all file descriptors, sockets, and `mmap` regions closed/unmapped on every error path?
- **Live wiring:** Is the new behavior actually reachable via a compiled binary, CLI flag, or live IPC path—not just a unit test?
- **Scope discipline:** Keep `Makefile`, shared headers, and unrelated subsystems untouched unless required by your PR.

---

## How to Submit a Pull Request

1. **Fork and branch** from `main` using a descriptive branch name (e.g., `fix/drm-atomic-vrr` or `feat/wayland-xdg-popup`).
2. **Keep commits focused** — separate refactoring from behavioral changes when practical.
3. **Include verbatim verification evidence** in your PR description:
   - What problem this solves and which user-facing path it improves.
   - Summary of `make qa` output (total checks passed, 0 failures, 0 skips).
   - `make bench` timings (if performance-sensitive) or rendered screenshot (if UI/compositor-related).
4. **Respond to review feedback** with clean follow-up commits; maintainers will squash or merge once CI and review pass.

---

## Good First Issues

Looking for a high-impact place to start? These areas directly strengthen KiraOS on real hardware and everyday workflows:

- **DRM/KMS Hardware Testing (`src/kira_drm.c`, `src/kira_drm_atomic.c`, `src/kira_edid_hdr.c`)**
  Test `kira-compositor` on real AMDGPU, Intel Xe/i915, Nouveau, and QEMU/virtio-gpu outputs. Report EDID parsing edge cases, multi-monitor mode selection bugs, HDR10/VRR quirks, and atomic page-flip behavior.
- **Wayland Client Integration (`src/kira_wayland_*.c`)**
  Test real third-party Wayland clients (terminals, browsers, Waydroid surfaces, SDL2/Vulkan apps) against `kira-compositor` and tighten protocol compliance across `xdg_shell`, `zwlr_layer_shell_v1`, `wl_seat`, `zwp_linux_dmabuf_v1`, and `zwp_input_method_v2`.
- **Localization & Input Methods (`src/kira_locale.c`, `src/kira_utf8.c`, `src/kira_xkb.c`, `src/kira_wayland_input_method.c`)**
  Add keyboard layouts, UTF-8/grapheme rendering tests, right-to-left or CJK/Indic text handling, and localized UI strings for the Silk-Aurora shell and `kira-ctl`.
- **Live CLI & Diagnostics (`kira-ctl`, `scripts/kira-live-demo.sh`)**
  Improve human-readable diagnostics, JSON output modes, and error messages for inspecting running services, sandboxes, and `AF_UNIX` IPC endpoints.
- **Installer & ISO Hardware Matrix (`scripts/kira-install.sh`, `scripts/kira-build-iso.sh`)**
  Verify `--dry-run` partition planning across NVMe, SATA, and virtio block devices, and test bootable UEFI ISO behavior in QEMU/KVM (`OVMF`) and real UEFI firmware.

---

## Code of Conduct & License

Be direct, technical, and respectful in code reviews and discussions—critique code and architectures, never people. By contributing to KiraOS, you agree that your contributions will be licensed under the [MIT License](LICENSE).
