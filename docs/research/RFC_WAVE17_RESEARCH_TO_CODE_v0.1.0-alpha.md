# RFC-W17: Delta Research-to-Code Synthesis Blueprint (`v0.1.0-alpha`)

**Date:** 2026-12-08  
**Baseline:** Post-Team-1-Wave-17, Post-Team-2-Wave-15, Post-Team-3-Wave-14, Post-Team-4-Wave-16 (`make clean && make all` 0 warnings across all 6 binaries, `make qa` 352/352 PASS, Security Gate `PASS=113/0` Checks 1–43, `make bench` 6/6 PASS `582 ms`, `1920x1080` Chromium 156 Visual QA 0 errors/0 clipping)  
**Scope:** Strictly **delta-only** clean-room cross-check of Research Wave 6 (`16` Clipboard/DnD/Portals, `17` Console/PTY/VT100, `18` LSA/DPAPI/Vault/FIDO2) and remaining un-audited live modules across Teams 1–4. Zero duplication of `RFC-W15` or `RFC-W16` (all 16 prior proposals are 100% closed).  
**Clean-Room Rule:** Strictly `v0.1.0-alpha`, zero proprietary code, zero unwired stubs — every proposal fixes verified P1/P2 bugs or wires already-linked modules into live CLI/shell paths.

---

## 1. Executive Cross-Check Summary (Adversarial Self-Q&A)

| Pillar | Where KiraOS `v0.1.0-alpha` Is Already Stronger | Top Newly Verified P1/P2 Bugs & Live Wiring Gaps | Over-Engineering to Avoid |
| :--- | :--- | :--- | :--- |
| **Team 1** (`Auth/Vault/FIDO2/Crypto` vs Note `18`) | Modular zero-dep C11 crypto vs `lsass.exe` monolith; ChaCha20 + EtM HMAC-SHA256 vault; strict canonical CBOR/DER/SSH-cert parsers; zero MD4/MD5/SHA-1/RC4 downgrade agility. | `kira_vault.c:454,1121,1276,1304` raw `fopen` save/load, silent `time()`/`clock()` PRNG fallback, unbounded `kdf_iterations` CPU-DoS; `kira_x509.c:640,709,741` outer/inner `sig_alg` mismatch & inverted validity; `kira_fido2_cbor.c:742,801` missing `COSE_Key` on `AT=1` & dup keys; `kira_passkey_ecdsa.c:443` missing P-256 on-curve check; 6 crypto modules dead-linked in `kira-pkg`. | No resident `lsass`-like auth daemon yet; no `KVLT` v2 wire rewrite; no full PKIX/OCSP/CRL engine. |
| **Team 2** (`Clipboard/DnD/PTY/VT100/Shell` vs Notes `16`–`17`) | Out-of-process zero-DLL parsers vs `csrss.exe`/`explorer.exe`; native 30s sensitive-clipboard TTL + volatile zeroize; Wayland v3 DnD action intersection; loopback-hardened `kira-shell` bridge. | `kira_pty_vt100.c:328-381` OSC/DCS/APC payload leak + missing `CAN`/`SUB` + no `OSC 52` read-deny; `kira_pty.c:155,213,424` orphaned PGID children (`kill(pid)` vs `kill(-pid)`), missing `IUTF8`, unbounded `TIOCSWINSZ`; `kira_clipboard_mime.c:89,224,368` parameterized hint bypass, `PRIMARY` clobbers `CLIPBOARD`, no focus/Wine barrier; `kira_dnd.c:140,301` `%2e%2e%2f` traversal; `app_terminal.js:645` raw ANSI leak. | No GPU/Sixel/HarfBuzz terminal or WebSocket PTY over HTTP; no XDG Portal FUSE bind-mounts yet; no heap scrollback rewrite. |
| **Team 3** (`PWA/Wine/Binder/Android ART-AAB-Zygote`) | Hardened `kira_waydroid` ZIP/Zip-Slip preflight wired into `kira-run`; LE-safe Binder parcels; Adler-32 OAT & zero-cap Zygote baseline; bounded RFC 8259 PWA JSON parser. | `kira_pwa.c:811,1060,401` + `kira_run.c:331,1883` `fopen` symlink/FIFO, cross-origin `scope` bypass, Landlock RW path mismatch & `cmd_pwa()` dead-code bypass; `kira_wine.c:301,371,513` missing `readlink("dosdevices/c:") == "../drive_c"` (`c: -> /` escape) & env injection; `kira_binder.c:224,394` truncated UTF-8 OOB read & UTF-16 NUL smuggling; `kira_android_aab.c:345,648` shell/`..` injection; `kira_android_zygote.c:731` untrusted `--seinfo=privapp` privesc. | No C11 Chromium CSP/ServiceWorker engine; no kernel `/dev/binder` ioctl driver or AOSP `libart` JIT; no `system()`/`popen()` in runtime planners. |
| **Team 4** (`KiraAI: models/vec/md/chat_ui/schema`) | Explicit-stack BPE decode (`kira_tok`); UTF-8 forward-progress chunking (`kira_chunk`); strict RFC 8259 int64 & surrogate handling (`kira_schema`); zero-heap chat ring (`kira_chat_ui`). | `kira_models.c:166,193,233,286` `stat`+`fopen` symlink TOCTOU, unbounded tensor/kv counts, `uint64_t` wrap bypassing RAM/VRAM budgets; `kira_vec.c:166,207,375` float32 narrowing overflow/underflow & `NaN` cosine/`min_score` bypass; `kira_md.c:205-368` unbounded recursion stack-overflow DoS + ESC passthrough; `kira_chat_ui.c:617-668` fence breakout & mid-UTF-8 truncation; `kira_schema.c:400,992` unknown-key $O(K^2)$ & pre-validation string heap blowup. | No `-lm` or external regex/CommonMark deps; no nested-object tool schemas; no HNSW index inside flat `kira_vec.c`. |

---

## 2. Concrete Clean-Room Engineering Proposals (8 Delta Proposals Across Teams 1–4)

### Team 1 — Vault/Crypto Fail-Closed Hardening & Live Cert Inspection (`Note 18`)

#### `RFC-W17-T1-A`: `kira_vault` Fail-Closed Entropy, Atomic `0600` Persistence, KDF-DoS Cap & TLS Zeroization
- **Target Files:** `include/kira_vault.h`, `src/kira_vault.c`, `src/kira_tls13_ks.c`, `tests/test_vault.c`, `tests/test_tls13_ks.c`
- **C11 APIs & Fixes:**
  - Add `#define KIRA_VAULT_MAX_KDF_ITER 2000000U` and `KIRA_VAULT_ERR_ENTROPY = -10` in `include/kira_vault.h`.
  - Replace `fopen("/dev/urandom")` + weak `time()`/`clock()` fallback (`src/kira_vault.c:454-497`) with fail-closed `getrandom(2)` (`EINTR`/partial-read loop) returning `KIRA_VAULT_ERR_ENTROPY` on failure.
  - Replace `fopen(path, "wb")` in `kira_vault_save_file()` (`L1276`) with `O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600` + `fchmod(0600)` + `fsync()` + atomic `rename()` + dir-`fsync()`; replace `fopen(path, "rb")` in `kira_vault_load_file()` (`L1304`) with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC` + `fstat()` `S_ISREG`.
  - Reject `kdf_iterations > KIRA_VAULT_MAX_KDF_ITER` (`L1121`), stage `kira_vault_change_passphrase()` (`L790`) in a temp `kira_vault_t` (atomic on error), and zero `out_buf` on `KIRA_VAULT_ERR_TAMPERED` (`L927`).
  - Add compiler barrier `__asm__ volatile("" : : "r"(ptr) : "memory")` to `kira_tls13_memzero()` (`src/kira_tls13_ks.c:5`) and `const volatile uint8_t *` to `kira_tls13_finished_verify()` (`L485`).
- **Verification:** Tests prove `0600` atomic save, symlink/FIFO rejection, `< 1 ms` rejection of `kdf_iterations = 0xFFFFFFFF`, and `out_buf` zeroing on tamper.

#### `RFC-W17-T1-B`: X.509 / FIDO2-CBOR / Passkey-ECDSA Invariants & Live `kira-pkg inspect-cert`
- **Target Files:** `src/kira_x509.c`, `src/kira_fido2_cbor.c`, `src/kira_passkey_ecdsa.c`, `src/kira_pkg.c`, `tests/test_x509.c`, `tests/test_fido2_cbor.c`, `tests/test_passkey_ecdsa.c`
- **C11 APIs & Fixes:**
  - `src/kira_x509.c:712,755`: Reject outer vs. TBS `signatureAlgorithm` mismatch (`KIRA_X509_ERR_STRUCTURE`) and inverted `not_before > not_after` (`KIRA_X509_ERR_TIME`).
  - `src/kira_fido2_cbor.c:742,822`: Require valid `COSE_Key` when `AT` flag is set (`KIRA_CBOR_ERR_TRUNCATED`), reject duplicate map labels (`seen_mask`) and empty/missing-`kty`/`alg` maps (`KIRA_CBOR_ERR_MALFORMED`).
  - `src/kira_passkey_ecdsa.c:466`: Enforce `kira_pkecdsa_p256_point_on_curve(key->x, key->y)` inside `kira_pkecdsa_validate_cose_key()` for `ES256`.
  - `src/kira_pkg.c`: Wire live `kira-pkg inspect-cert <path> [--format x509|ssh] [--json]` (`O_NOFOLLOW | S_ISREG` bounded read) exercising already-linked `kira_x509` and `kira_ssh_ed25519_cert`.
- **Verification:** Regression tests for outer/inner OID mismatch, truncated `AT=1` authdata, duplicate CBOR keys, off-curve P-256 point, and live `kira-pkg inspect-cert --json`.

---

### Team 2 — VT500/PTY Lifecycle & Clipboard/DnD/Terminal Hardening (`Notes 16`–`17`)

#### `RFC-W17-T2-A`: VT500/OSC-Safe Terminal Parser & PTY Process-Group / `TIOCSTI` Hardening
- **Target Files:** `include/kira_pty_vt100.h`, `src/kira_pty_vt100.c`, `include/kira_pty.h`, `src/kira_pty.c`, `src/kira_term_ui.c`, `tests/test_pty_vt100.c`, `tests/test_pty.c`, `tests/test_term_ui.c`
- **C11 APIs & Fixes:**
  - Expand `kira_vt100_state_t` with `CSI_IGNORE`, `OSC_STRING`/`OSC_ESC`, and `DCS_IGNORE`/`DCS_ESC`; abort CSI/OSC on `CAN`/`SUB`; add `kira_vt100_set_security_policy()`, `kira_vt100_get_title()` (C0/C1 stripped), and `kira_vt100_get_osc52_blocked_count()` (always denying `OSC 52;c;?` reads).
  - Fix `kira_pty_close()` (`src/kira_pty.c:424`) to signal `-pty->child_pid` (PGID teardown), set `IUTF8` on slave `termios` (`L213`), clamp `cols <= 512` / `rows <= 256`, add `kira_pty_check_legacy_tiocsti(int *out_value)`, and bound/fix `pty_ingest_bytes()` OSC/CSI handling.
  - Strip C0/ESC in `kira_term_ui.c:79` and replace stale `"v1.1.0 Aurora"` strings (`L476,488`) with `"v0.1.0-alpha"`.
- **Verification:** Split-byte tests confirm zero OSC/DCS grid leaks and `OSC 52;?` blocking; PTY close reaps background PGID children (`ESRCH`); `kira_term_ui` reports `v0.1.0-alpha`.

#### `RFC-W17-T2-B`: Clipboard/DnD Security Barriers & `kira-shell` Terminal ANSI/Posture Wiring
- **Target Files:** `include/kira_clipboard_mime.h`, `src/kira_clipboard_mime.c`, `include/kira_dnd.h`, `src/kira_dnd.c`, `include/kira_wayland_dnd_proto.h`, `src/kira_wayland_dnd_proto.c`, `shell/public/js/app_terminal.js`, `shell/server/kira_bridge.mjs`
- **C11 & JS APIs & Fixes:**
  - `kira_clipboard_mime`: Strict `type/subtype` validation (rejecting spaces/wildcards/non-ASCII), base-MIME matching for `x-kde-passwordManagerHint;...`, separate `PRIMARY` vs `CLIPBOARD` active slots, plus `kira_cmime_set_offer_gated()` and `kira_cmime_negotiate_active_for()` (focus/serial gate + `KIRA_CMIME_PEER_UNTRUSTED` Wine/Proton sensitive barrier).
  - `kira_dnd` & `kira_wayland_dnd_proto`: Add `KIRA_DND_ERR_PATH_TRAVERSAL` rejecting `%2e%2e%2f`/`..`/C0 bytes in `file://` URIs; case-insensitive MIME deduplication, block privacy-hint MIMEs in drags, and add `kira_wldnd_request_receive_gated()`.
  - `kira-shell`: Add `stripAnsiControlSequences()` in `app_terminal.js`, wire built-ins `boot-plan`, `crashes`, and `term-posture`, and add `GET /api/terminal/posture` in `kira_bridge.mjs`.
- **Verification:** Unit tests prove parameterized hint detection, independent `PRIMARY`/`CLIPBOARD`, untrusted-peer denial, `%2e%2e%2f` DnD rejection, and `1920x1080` Chromium Visual QA 0 errors.

---

### Team 3 — Multi-Platform Runtime Hardening (PWA, Wine, Binder, Android ART/AAB/Zygote)

#### `RFC-W17-T3-A`: PWA Origin/Manifest & Wine Prefix Hardening + Live `kira-run` Wiring
- **Target Files:** `include/kira_pwa.h`, `src/kira_pwa.c`, `include/kira_wine.h`, `src/kira_wine.c`, `src/kira_run.c`, `tests/test_pwa.c`, `tests/test_wine.c`
- **C11 APIs & Fixes:**
  - Align `KIRA_PWA_DEFAULT_PROFILES` to `"/var/lib/kira/pwa/profiles"` (matching `kira_run.c:331` Landlock RW rule); harden `kira_pwa_parse_file()` with `O_NOFOLLOW | S_ISREG`; add `kira_pwa_validate_scope_match()` & `kira_pwa_validate_theme_color()`; block `..`/shell metachars in absolute URLs; wire `cmd_pwa()` (`src/kira_run.c:1883`) to call `kira_pwa_build_argv()`.
  - Harden `kira_wine.c` with `0700` dirs, `lstat()` symlink rejection in `wine_mkdir_p()`, `O_NOFOLLOW`/`0600` `kira_prefix.meta`, `readlink("dosdevices/c:") == "../drive_c"` validation, and `kira_wine_validate_env_token()` wired into `kira_run.c` `cmd_plan()`.
- **Verification:** Tests reject symlink/FIFO manifests, cross-origin scopes, `theme_color` flag injection, `dosdevices/c: -> /` escape, and `dxvk_hud` metachars; `kira-run --pwa-launch --dry-run --json` uses unified `/var/lib/kira/pwa/profiles/...`.

#### `RFC-W17-T3-B`: Binder/AAB/Zygote/ART Parser & Sandbox Hardening + Live ART `--inspect`
- **Target Files:** `src/kira_binder.c`, `include/kira_android_aab.h`, `src/kira_android_aab.c`, `include/kira_android_zygote.h`, `src/kira_android_zygote.c`, `include/kira_android_art.h`, `src/kira_android_art.c`, `src/kira_run.c`
- **C11 APIs & Fixes:**
  - `kira_binder.c`: Fix truncated 3-/4-byte UTF-8 OOB read past NUL in `utf8_next_cp()` (`L224-242`), reject embedded UTF-16 `0x0000` in `read_string16()`, and cap `data_size <= KIRA_BINDER_MAX_BYTES_LEN` in `txn_decode()`.
  - `kira_android_aab.c`: Add `KIRA_AAB_ERR_UNSAFE_INPUT` + `kira_aab_path_is_safe()` blocking `..`/shell metachars in split filenames & `waydroid app install` formatter, checked `total_bytes` add, and array bounds guards.
  - `kira_android_zygote.c`: Add `kira_zygote_plan_sandbox_policy(req, allow_priv_app, out_plan)` (default `false`), reject duplicate security flags & `..` `--app-data-dir=`, enforce `local_gid == local_uid` and `dumpable = false` on isolated apps, and clamp `group_count`.
  - `kira_android_art.c` + `kira_run.c`: Reject overlapping/duplicate VDEX sections & OOB OAT offsets; add `kira_art_parse_file()` (`O_NOFOLLOW | S_ISREG`) and wire `.vdex`/`.oat` inspection into `kira-run --inspect`.
- **Verification:** Adversarial tests for truncated UTF-8, embedded UTF-16 NUL, `$(id).apk` AAB injection, `--seinfo=privapp` privesc, isolated-app GID/dumpable enforcement, and live `kira-run --inspect` on synthetic `.vdex`/`.oat`.

---

### Team 4 — KiraAI Model Registry, Vector Math, Markdown/Chat & Schema Hardening

#### `RFC-W17-T4-A`: `kira_models` Symlink/Budget Overflow & `kira_vec` Dynamic-Range/NaN Hardening
- **Target Files:** `include/kira_models.h`, `src/kira_models.c`, `include/kira_vec.h`, `src/kira_vec.c`, `tests/test_models.c`, `tests/test_vec.c`
- **C11 APIs & Fixes:**
  - `kira_models.c`: Add `KIRA_GGUF_MAX_TENSORS (1000000ULL)` / `KIRA_GGUF_MAX_KV (1000000ULL)`, switch inspect/scan to `open`/`openat(..., O_RDONLY | O_NOFOLLOW | O_CLOEXEC)` + `fstat()` `S_ISREG`, reject control chars in filenames, and use overflow-safe saturating `uint64_t` math in `kira_models_estimate_memory()`.
  - `kira_vec.c`: Add double-precision `kira_vec_sqrtd()` + max-abs rescaled norm `kira_vec_l2_norm_d()` eliminating float32 narrowing overflow/underflow on `1e20f`/`1e-25f` vectors; return `0.0f` on non-finite inputs; reject `!kira_vec_isfinite(min_score)` with `KIRA_VEC_ERR_ARGS`.
- **Verification:** Tests prove symlink/FIFO rejection, zero `uint64_t` budget wrap, exact `1.0f` similarity on `{1e20f, 1e20f}` and `{1e-25f, 1e-25f}`, and `min_score = NAN` rejection.

#### `RFC-W17-T4-B`: `kira_md` Recursion/ESC, `kira_chat_ui` Fence/UTF-8 & `kira_schema` DoS Hardening
- **Target Files:** `src/kira_md.c`, `src/kira_chat_ui.c`, `src/kira_schema.c`, `tests/test_md.c`, `tests/test_chat_ui.c`, `tests/test_schema.c`
- **C11 APIs & Fixes:**
  - `kira_md.c`: Bound `parse_inline_rec()` to `KIRA_MD_MAX_INLINE_DEPTH (16U)` and `KIRA_MD_MAX_DELIM_SCAN (4096U)`, add `SIZE_MAX` allocation guards, and strip C0/ESC/DEL control bytes.
  - `kira_chat_ui.c`: Compute dynamic CommonMark backtick fence length `max(3, max_run + 1)` in `export_markdown()`, strip C0/ESC bytes, guard `writer_printf()` `SIZE_MAX` overflow, and clamp truncations on valid UTF-8 boundaries.
  - `kira_schema.c`: Cap unknown keys at `KIRA_SCHEMA_MAX_UNKNOWN_KEYS (256U)` with `SIZE_MAX / sizeof(char *)` guard and enforce `param->max_len` *during* `parse_json_string()` decode before heap blowup.
- **Verification:** Tests prove 10,000 nested `**` parses in `< 5 ms`, ```` ``` ```` tool output cannot break out of exported Markdown fences, UTF-8 truncation stays valid, and 1 MB strings reject early against `max_len = 32`.
