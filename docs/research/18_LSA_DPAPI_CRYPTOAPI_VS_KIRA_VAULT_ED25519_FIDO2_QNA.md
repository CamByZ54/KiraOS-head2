# Subsystem 18: LSA, SAM, DPAPI & CryptoAPI vs. `kira_vault`, Ed25519 & FIDO2/CTAP2
**Clean-Room Architectural Research & Deep Self-Q&A Study for KiraOS `v0.1.0-alpha`**

- **Date:** 2026-12-08
- **Scope:** Clean-room architectural study of Windows NT 5.x `LSASS`/`LSA` (Local Security Authority), `SAM` (Security Accounts Manager), `DPAPI` (Data Protection API master-key hierarchy), and `CryptoAPI` (`advapi32` / CSP provider dispatch in `nt5src-master.zip` and `win2k-master.zip`), cross-referenced against KiraOS `v0.1.0-alpha` (`include/kira_vault.h`, `include/kira_auth.h`, `include/kira_kdf.h`, `include/kira_aead.h`, `include/kira_ed25519.h`, `include/kira_fido2_cbor.h`, plus `include/kira_tpm2.h` and `include/kira_passkey_ecdsa.h`).
- **Clean-Room Compliance:** Zero proprietary code, comments, or struct definitions are reproduced; strictly high-level architectural layering, security invariants, and Linux-native engineering trade-offs.

## 1. Architectural Layering Map

- **Windows NT 5.x Security Monolith (`LSASS` + `SAM` + `DPAPI` + `CryptoAPI`):**
  - **LSA / `lsass.exe`:** Single privileged `SYSTEM` protected subsystem hosting authentication packages (`MSV1_0` NTLM, Kerberos), interactive logon dispatch (`LsaLogonUser`), active logon-session credential caches, audit policy, EFS (`efssrv`), SAM server, and DPAPI service in one shared virtual address space.
  - **SAM (`samsrv`):** Local account and credential store backed by Registry hives; password hashes (LM/NT MD4) are wrapped by a BootKey/SysKey layer (`enckey`) derived via MD5 + RC4 stream obfuscation rather than authenticated encryption or hardware sealing.
  - **DPAPI (`dpapisvc` + `crypt32`):** User-scoped secret protection (`CryptProtectData`) backed by per-user rotating Master Keys (`keyman`) encrypted under a password-derived key (PBKDF/HMAC-SHA1 + 3DES/RC4), paired with local/domain backup and recovery keys (`keybckup`) over RPC.
  - **CryptoAPI (`advapi32` -> CSPs like `rsabase`/`rsaenh`):** Dynamically loaded, Authenticode-signed Cryptographic Service Provider DLLs exposing caller-selected `ALG_ID` agility (MD5, SHA-1, RC4, DES/3DES, RSA).
- **KiraOS `v0.1.0-alpha` Native Modular Crypto & Identity Stack (Pure C11, Zero External Deps):**
  - `include/kira_vault.h` (`src/kira_vault.c`) — Authenticated credential vault (64 entries, PBKDF2-HMAC-SHA256 key derivation, independent 256-bit `enc_key`/`mac_key`, ChaCha20 + Encrypt-then-MAC HMAC-SHA256 over domain/name AAD/nonce/ciphertext, constant-time verify, volatile zeroization on lock/destroy).
  - `include/kira_auth.h` (`src/kira_auth.c`) — Multi-user/multi-seat session & lock-screen manager (32 users/sessions, salted iterated SHA-256, constant-time token/hash comparison, exponential lockout backoff `5s..300s`, screen-lock on suspend).
  - `include/kira_kdf.h` — Standalone RFC 2898/8018 PBKDF2-HMAC-SHA256 engine with constant-time compare and volatile zeroization.
  - `include/kira_aead.h` — RFC 8439 `AEAD_CHACHA20_POLY1305` (portable constant-time 5x26-bit limb Poly1305, verify-before-decrypt, zero-on-auth-failure).
  - `include/kira_ed25519.h` — RFC 8032 Ed25519 + SHA-512 deterministic signatures for `.kira` packages/OTA (canonical point decoding, `0 <= S < L`, all-zero pubkey rejection, constant-time scalar mult).
  - `include/kira_fido2_cbor.h` & `include/kira_passkey_ecdsa.h` — Strict canonical RFC 8949 CBOR codec, WebAuthn/CTAP2 `AuthenticatorData` (`rp_id_hash`, `UP`/`UV`/`BE`/`BS`/`AT`/`ED`, `sign_count`) & `COSE_Key` (`ES256`/`EdDSA`) parsers, plus canonical DER ECDSA P-256 validation.
  - `include/kira_tpm2.h` — TPM 2.0 wire framing (`Startup`, `GetRandom`, `PCR_Read`, `PCR_Extend`) and SHA-256 measured-boot event-log replay verifier.

## 2. Compact Architectural Comparison

| Dimension | NT 5.x (`LSASS`/`SAM`/`DPAPI`/`CAPI`) | Modern Linux (`systemd-homed`/Keyring) | KiraOS `v0.1.0-alpha` (Current) | KiraOS Target Hardening |
|---|---|---|---|---|
| **Process Blast Radius** | Monolithic `lsass.exe` holds all logon hashes, Kerberos TGTs, SAM, DPAPI, EFS | Split PAM, `keyctl` kernel keyring, per-user encrypted home | Pure-C11 isolated libraries; `kira-run` enforces `RLIMIT_CORE=0` | Dedicated vault/auth daemons with `PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`, `mlock()` |
| **Credential Sealing** | SAM SysKey (MD5+RC4); DPAPI Master Key (HMAC-SHA1 + 3DES/RC4) + domain backup | LUKS2/Argon2id + TPM2 PCR-bound unseal | `kira_vault`: PBKDF2-SHA256 (`10k` iter) + ChaCha20 + HMAC-SHA256; `fopen("wb")` | Atomic `O_CREAT\|O_EXCL` `0600` + `fsync` + `rename()`; `kira_aead` + TPM2 seal |
| **Crypto Agility** | High agility via CSP `ALG_ID` (MD5, RC4, SHA-1, 40/56-bit export legacy) | OpenSSL/libgcrypt policy profiles (`DEFAULT`, `FUTURE`) | Opinionated modern set: ChaCha20-Poly1305, Ed25519, SHA-256/512 | Zero legacy algos; versioned ciphersuite IDs only for post-quantum migration |
| **Auth Factor** | Password-derived NT hash (pass-the-hash replayable) + Kerberos | PAM password + `pam_u2f` / FIDO2 | `kira_auth` salted iterated SHA-256 (`4096` iter); `kira_fido2_cbor` ready | Wire FIDO2/CTAP2 passkey challenge-response directly into `kira_auth_login` |
| **Nonce & Entropy** | User-mode `CryptGenRandom` (RC4/SHA-1 PRNG); unsalted SAM hashes | Kernel `getrandom(2)` CSPRNG + unique per-record IVs | `/dev/urandom` reads + monotonic `nonce_counter` in `kira_vault` | `getrandom(2)` syscall with fail-closed error handling + CSPRNG session tokens |

## 3. Deep Architectural Self-Q&A

### Q1: Why does Windows NT's monolithic `LSASS` credential cache create a catastrophic blast radius, and how does KiraOS's isolated process + `kira_vault` model defeat memory scraping and pass-the-hash?

**NT 5.x `LSASS` Architecture & Failure Mode:**
- By co-locating `MSV1_0` (NTLM), Kerberos, `samsrv`, `dpapisvc`, and `efssrv` inside one `SYSTEM` process (`lsass.exe`), NT minimized cross-process LPC hops during interactive and network logons.
- Because NTLM relies on password-equivalent NT hashes (unsalted MD4 of UTF-16LE passwords) and `LSASS` caches active logon credentials in user-mode heap memory for single sign-on, any local administrator or kernel-level `ReadProcessMemory` / minidump against `lsass.exe` harvests every logged-in user's reusable credentials simultaneously (pass-the-hash and Kerberos ticket extraction).
- Windows eventually required hypervisor-enforced Credential Guard (VBS/VTL1) two decades later specifically to evacuate secrets out of `LSASS`'s reachable address space.

**KiraOS `v0.1.0-alpha` Defense-in-Depth:**
- KiraOS avoids a single omnibus credential monolith: authentication (`kira_auth`), secret storage (`kira_vault`), and sandboxed app execution (`kira-run`) are strictly separated.
- `kira_vault` keeps entries encrypted in memory (`kira_vault_entry_t.ciphertext` + `mac_tag`), derives split `enc_key`/`mac_key`, and immediately scrubs active keys via non-optimizable volatile `kira_vault_memzero()` on `kira_vault_lock()` and full-struct wipe on `kira_vault_destroy()`.
- **Hardening Delta:** While `src/kira_run.c` already enforces `RLIMIT_CORE=0` for sandboxed apps, any resident vault/auth daemon must additionally invoke `prctl(PR_SET_DUMPABLE, 0)`, `setrlimit(RLIMIT_CORE, 0)`, `mlock()` on key pages, and `MADV_DONTDUMP` so neither core dumps, swap files, nor same-UID `ptrace` can scrape live key material.

### Q2: How does NT `DPAPI`'s user-master-key + recovery-key hierarchy compare to modern KDF + TPM2-sealed key wrapping + `0600` atomic vault storage?

**NT `DPAPI` Hierarchy & Trade-Offs:**
- `dpapisvc` decouples blob encryption from password changes via a two-tier hierarchy: each user owns rotating 512-bit Master Keys on disk, encrypted under a key derived from the user's logon password (historically PBKDF/HMAC-SHA1 + 3DES, with legacy RC4 fallback). Application blobs (`CryptProtectData`) derive per-blob symmetric keys from the active Master Key plus optional caller entropy.
- To prevent permanent data loss on admin password resets, `keyman`/`keybckup` automatically back up each Master Key under a Domain Controller's RSA recovery key (or local recovery key), creating a high-value central escrow target: compromising the domain backup key decrypts every user's DPAPI blobs offline.
- Similarly, SAM's SysKey (`enckey.c`) layered MD5+RC4 encryption over password hashes using a machine-local boot key, which offered obfuscation against casual hive reads but lacked authenticated integrity and hardware binding.

**KiraOS `v0.1.0-alpha` KDF + TPM2 + Atomic Persistence:**
- `kira_vault.h` / `kira_kdf.h` use RFC 2898 PBKDF2-HMAC-SHA256 with a 128-bit random salt and independent 256-bit encryption and MAC keys, authenticating metadata (domain separator, entry name AAD, length, nonce, ciphertext) before decrypting.
- Combining user passphrase KDF output with a hardware-bound secret sealed via `kira_tpm2.h` PCR policy (binding unlock to verified measured-boot state rather than a network escrow key) eliminates both offline brute-force and domain-wide master-key compromise.
- **Concrete Codebase Gap Found:** `src/kira_vault.c:1276` currently persists vaults via `fopen(path, "wb")` followed by `fwrite()`/`fclose()`. That inherits process `umask` (risking `0644` world-readable ciphertext) and truncates in place (risking vault corruption on power loss). It must be upgraded to `open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600)` -> `write()` -> `fsync()` -> atomic `rename()` -> parent-dir `fsync()`.

### Q3: Why did legacy `CryptoAPI` algorithm agility lead to systemic downgrade vulnerabilities, and how do KiraOS's opinionated primitives eliminate them?

**Legacy `CryptoAPI` (`advapi32` + CSPs) Pitfalls:**
- Designed in 1995 under US export-control regimes, `CryptoAPI` separated `advapi32` dispatch (`cryptapi.c`) from pluggable CSP DLLs (`rsabase` 40-bit vs `rsaenh` 128-bit) and required Authenticode file-signature verification on every loaded provider.
- Exposing unrestricted `ALG_ID` agility allowed callers and protocols to negotiate broken primitives (`CALG_MD5`, `CALG_RC4`, `CALG_SHA1`, `CALG_DES`) and unauthenticated CBC/stream modes for decades, causing padding-oracle, length-extension, and collision/downgrade attacks.
- Furthermore, generic C `ZeroMemory()` calls in legacy crypto code were routinely stripped by optimizing compilers via dead-store elimination.

**KiraOS Opinionated Cryptography:**
- KiraOS intentionally rejects runtime algorithm negotiation in favor of one vetted, non-malleable primitive per role:
  - **AEAD (`include/kira_aead.h`):** RFC 8439 `AEAD_CHACHA20_POLY1305` with portable constant-time 5x26-bit limb Poly1305, strict verify-before-decrypt, and automatic `kira_aead_memzero()` on authentication failure.
  - **Signatures (`include/kira_ed25519.h`):** RFC 8032 Ed25519 + SHA-512 with deterministic nonces (zero RNG-failure key leakage), canonical point decoding (`y < p`, rejecting negative zero), canonical scalar check (`0 <= S < L`), all-zero public-key rejection, and constant-time scalar multiplication.
  - **Side-Channel Hygiene:** Every module (`kira_vault`, `kira_auth`, `kira_kdf`, `kira_aead`, `kira_ed25519`) ships dedicated constant-time comparators (`ct_memcmp`/`consttime_eq`) and volatile-pointer `memzero`/`secure_zero` wipes.

### Q4: How do FIDO2/CTAP2 hardware passkeys (`kira_fido2_cbor.h` + `kira_passkey_ecdsa.h`) fundamentally supersede password-only authentication (`SAM`/`LSA` and `kira_auth.h`)?

**Password-Only Structural Limits:**
- Even with `kira_auth.h`'s strong defenses—per-user 128-bit salt, constant-time hash comparison, and exponential lockout backoff (`5s` base up to `300s` cap after 3 failures)—passwords remain shared secrets vulnerable to phishing, shoulder-surfing, reuse, and offline cracking if the hash store leaks (especially at `KIRA_AUTH_DEFAULT_ITERATIONS = 4096`, which is fast for unit tests but weak against GPU attackers).

**FIDO2 / WebAuthn CTAP2 Asymmetric Binding:**
- `include/kira_fido2_cbor.h` implements a strict, non-allocating RFC 8949 canonical CBOR codec (rejecting indefinite-length items, non-canonical integer encodings, trailing garbage, invalid UTF-8, and nesting depth > 32) alongside a CTAP2 `AuthenticatorData` and `COSE_Key` parser.
- During authentication, the hardware token signs `authData || SHA-256(clientDataJSON)` with a device-bound private key (`ES256` validated via canonical DER in `kira_passkey_ecdsa.h` or `EdDSA` via `kira_ed25519.h`).
- **Four Cryptographic Guarantees:**
  1. `rp_id_hash` binds the assertion to the exact relying party or local host, making phishing replay impossible.
  2. `UP` (`0x01`) and `UV` (`0x04`) flags prove physical presence and biometric/PIN verification on the authenticator.
  3. Monotonic `sign_count` detects cloned hardware or software authenticators on subsequent logins.
  4. The OS stores only the public `COSE_Key`, so scraping the auth database yields zero reusable login secrets.

### Q5: How do entropy sourcing, nonce uniqueness, and session-token lifecycles differ between NT's legacy `SAM`/`LSA` stack and KiraOS's C11 primitives?

**NT 5.x Entropy & Session-Token Mechanics:**
- Legacy `CryptGenRandom` mixed user-mode heuristics into an RC4/SHA-1 PRNG; SAM stored unsalted MD4 NT hashes (making rainbow tables trivial across identical passwords); and NTLM challenge-response sessions lacked modern per-seat TTL expiry and idle screen-lock semantics.

**KiraOS `v0.1.0-alpha` Design & Audit Findings:**
- `kira_vault` mixes OS entropy from `/dev/urandom` (`src/kira_vault.c:461`) with a monotonic `nonce_counter` to guarantee unique 96-bit ChaCha20 nonces across updates.
- `kira_auth` issues 256-bit hex session tokens (`KIRA_AUTH_TOKEN_BYTES = 32`) with bounded TTL (`3600000 ms`), multi-seat tracking, constant-time token lookup (`kira_auth_session_find`), and `kira_auth_lock_all_sessions()` for suspend/resume hygiene.
- **Fail-Closed Entropy Rule:** Opening `/dev/urandom` via `fopen()` can fail inside minimal chroots or FD-exhausted sandboxes; both `kira_vault` and `kira_auth` should prefer Linux `getrandom(2)` (blocking until kernel CRNG init, immune to FD exhaustion) and fail closed rather than falling back to a software `rng_state` PRNG (`kira_auth_mgr_t.rng_state`) for salts or session tokens.

### Q6: What are the concrete clean-room engineering takeaways for KiraOS `v0.1.0-alpha`?

1. **Unify Vault Crypto on `kira_aead.h` + Atomic `0600` Storage:** Replace `kira_vault_save_file()`'s raw `fopen(path, "wb")` with `O_CREAT|O_EXCL|O_NOFOLLOW` `0600` temp-file write + `fsync` + atomic `rename()`, and migrate vault entry sealing to reuse `kira_aead_seal`/`kira_aead_open` directly to eliminate duplicate ChaCha20 code.
2. **Enforce Process Non-Dumpability for Credential Daemons:** Apply `prctl(PR_SET_DUMPABLE, 0)`, `setrlimit(RLIMIT_CORE, 0)`, `MADV_DONTDUMP`, and `mlock()` on `kira_vault_t` key pages at daemon startup, mirroring `kira-run`'s existing `RLIMIT_CORE=0` invariant.
3. **Raise Production KDF Work Factors & Add TPM2 Wrapping:** Keep low iteration counts (`4096`/`10000`) strictly for unit-test profiles, raise production defaults to `>= 600,000` PBKDF2-HMAC-SHA256 iterations (OWASP baseline) with a roadmap to Argon2id, and bind machine-level vault wrapping keys to `kira_tpm2.h` PCR measurements.
4. **Wire Passkey Login into `kira_auth.h`:** Extend `kira_auth_user_t` with an optional FIDO2 credential ID, `COSE_Key`, and monotonic `sign_count`, adding `kira_auth_login_fido2()` backed by `kira_fido2_cbor` + `kira_ed25519` / `kira_passkey_ecdsa`.

## 4. Threat-Model & Security Invariants Summary

- **Memory Scraping Resistance:** Credential-holding processes must never be core-dumpable (`PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`), never swap unlocked keys (`mlock()`), and always wipe keys via volatile stores (`kira_vault_memzero`, `kira_aead_memzero`).
- **Verify-Before-Decrypt Invariant:** No ciphertext byte may be released before constant-time tag verification succeeds (`kira_aead_open`, `kira_vault_get`); auth failure must zero the caller's output buffer.
- **No Unauthenticated Legacy Primitives:** Reject MD4, MD5, SHA-1, RC4, DES/3DES, and non-canonical CBOR/DER/Ed25519 encodings at parser boundaries before any cryptographic operation runs.
- **Fail-Closed Persistence & Entropy:** Vault writes must never expose world-readable permissions or partial files (`0600` atomic `rename()`), and entropy acquisition must fail closed on `getrandom(2)` error.

## 5. Actionable Clean-Room Checklist for KiraOS `v0.1.0-alpha`

- [ ] **Atomic `0600` Vault Persistence:** Harden `kira_vault_save_file()` (`src/kira_vault.c:1276`) to use `open(..., O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW, 0600)`, `fsync(fd)`, `rename()`, and directory `fsync()`.
- [ ] **Non-Dumpable Credential Process:** Enforce `prctl(PR_SET_DUMPABLE, 0)`, `RLIMIT_CORE=0`, `MADV_DONTDUMP`, and `mlock()`/`munlock()` around unlocked `kira_vault_t` key material.
- [ ] **Fail-Closed `getrandom(2)` Entropy:** Replace `fopen("/dev/urandom")` and software `rng_state` fallback in `kira_vault.c` / `kira_auth.c` with fail-closed `getrandom(2)`.
- [ ] **Production KDF Floor:** Raise production `KIRA_VAULT_DEFAULT_KDF_ITER` and `KIRA_AUTH_DEFAULT_ITERATIONS` to `>= 600,000` (keeping fast test overrides via policy struct) and track Argon2id as v0.2 KDF.
- [ ] **TPM2 Key-Wrap Integration:** Extend `kira_tpm2.h` with `TPM2_Create`/`TPM2_Unseal` framing to wrap `kira_vault` master keys against measured-boot SHA-256 PCRs (eliminating DPAPI-style central escrow).
- [ ] **FIDO2/CTAP2 Login Wiring:** Connect `kira_fido2_cbor` + `kira_passkey_ecdsa` / `kira_ed25519` into `kira_auth` for passwordless local/lock-screen unlock with strict `rp_id_hash`, `UV` flag, and `sign_count` checks.
- [ ] **Unified AEAD Primitive:** Consolidate `kira_vault` encryption onto `kira_aead_seal()` / `kira_aead_open()` (`RFC 8439 ChaCha20-Poly1305`) for single-source-of-truth constant-time crypto.
