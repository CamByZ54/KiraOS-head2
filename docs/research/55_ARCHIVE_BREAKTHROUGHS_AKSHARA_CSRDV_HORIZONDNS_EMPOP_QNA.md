# Study 55 — 3-Layer Local Archive Breakthroughs Cycle 6: `N50` Kira-Akshara, `N48` CS-RDV, `N45` Kira-HorizonDNS & `N51` EMPOP (`v0.1.0-alpha`)

**Date:** 2026-12-09 | **Wave:** Research Wave 19 (3-Layer Archive Breakthroughs Cycle 6 — Top 4 `BUILD_NOW`)
**Clean-Room Policy:** All Layer 1 analyses inspect real files inside `/working_dir/c_a9eac48f2cc02d52/gold_research/extracted/nt5src-master.zip` via Python `zipfile` to extract architectural mechanisms, data flows, and failure modes with **zero** proprietary code, comment, or struct copy-paste.
**Target Architecture:** KiraOS `v0.1.0-alpha` (strictly 6-binary pure C11: `kira-init`, `kira-run`, `kira-pkg`, `kira-ai`, `kira-compositor`, `kira-ctl` — zero 7th daemon; `kira-ai` links `-lm` + `libc` only).

---

## 1. `N50` — `Kira-Akshara`: Dual-Rail Phonetic & Confusable-Safe Collation Engine (`libkiranls`) — **Peer Score: 92.0 (`BUILD_NOW`, #1)**

### Layer 1: Local Archive (`nt5src-master.zip` -> `base/win32/winnls/`)
- **Paths Inspected (1,010 entries; 136 `.nls` tables = 11.60 MB):** `nls.h`, `section.c`, `tables.c`, `csrtables.c`, `security.c`, `mbcs.c`, `utf.c`, `string.c`, `map.c`, `data/other/locale.txt`, `data/sorting/unisort.txt`, `data/sorting/sortkey.nls` (262,148 B), `data/sorting/sorttbls.nls`, `data/other/l_intl.nls`, `data/other/l_except.nls`, `data/dlls/iscii/c_iscii.c` + `tables.c`.
- **Mechanisms:** Shared `\NLS` kernel sections created via CSRSS LPC (`CsrBasepNlsCreateSection`); flat 65,536-entry BMP `SORTKEY` array (`SM/AW/DW/CW`); stateful ISCII-91 DLL (`57002–57011`) despite Hindi (`0439`) being Unicode-only.
- **Real Failure Modes:**
  1. `UnicodeToUTF8` emits raw 3-byte CESU-8 surrogates (`ED A0 80`–`ED AF BF`); `UTF8ToUnicode` never rejects UTF-8 surrogates and silently drops malformed bytes when `MB_ERR_INVALID_CHARS` is omitted (WAF/path smuggling).
  2. `WideCharToMultiByte` enables lossy best-fit substitution by default unless `WC_NO_BEST_FIT_CHARS` is passed (homoglyph-to-ASCII metacharacter bypass).
  3. 16-bit BMP lock-in breaks supplementary Indic ranges (`U+11B00–U+11B5F`) and ships 11.60 MB of legacy codepage tables.

### Layer 2: 2025–2026 Frontier
- **ICU4X 2.0–2.4** ([ICU4X 2.4](https://github.com/unicode-org/icu4x/releases)): Zero-copy `postcard` blobs (`full.postcard` 8.01 MB) and compile-time `icu4x-datagen`, but Rust/FFI runtime (~18–20 MB) is too heavy for pure-C11 KiraOS.
- **Linux `glibc`/`musl` `iconv` CVEs:** `glibc` `/usr/lib/locale/locale-archive` hits ~105 MB and suffered `iconv` ISO-2022 OOB write ([CVE-2024-2961](https://www.sentinelone.com/vulnerability-database/cve-2024-2961/)); `musl` suffered EUC-KR `iconv` OOB write ([CVE-2025-26519](https://www.sentinelone.com/vulnerability-database/cve-2025-26519/)).
- **Unicode 18 & UTS #39:** [UTS #39 (Aug 2026)](https://www.unicode.org/reports/tr39/suggestions.html) warns Devanagari confusable tables remain sparse.
- **2025–2026 arXiv:** *LipiMix* ([arXiv:2611.41692](https://arxiv.org/html/2611.41692v1), Nov 2026) proves a 7-step deterministic Devanagari/Hinglish normalizer works for IR while warning homophonic collisions (`kala` -> कला/काला) must never be used in auth/safety checks. [arXiv:2508.14070](https://arxiv.org/html/2508.14070v1) shows local LLMs suffer 92–94% vulnerability to homoglyph/encoding prompt attacks; [arXiv:2512.13325](https://arxiv.org/pdf/2512.13325) highlights invisible format/tag watermarks.

### Layer 3: KiraOS-First Novel Invention (`N50`)
- **Dual-Rail Type-Enforced `libkiranls.a` (~38 KB `.rodata`, ~1,050 LOC pure C11, zero heap allocs, zero `iconv`):**
  - **Security Rail (`kira_sec_skel_t`):** Strict RFC 3629 UTF-8 decoder (hard-rejects surrogates/overlongs), flags/strips Bidi overrides (`LRO/RLO/PDI`) & invisible `Cf`/Tag watermarks (`U+E0000–U+E007F`), folds high-risk Cyrillic/Greek/fullwidth/Indic-digit homoglyphs via a 28 KB 2-stage trie, emitting `KIRA_SEC_*` policy flags for `kira-compositor` titlebars/clipboard and `kira-ai` pre-tokenizer firewall.
  - **Bilingual Linguistic Rail (`kira_dual_key_t`):** Single $O(n)$ pass producing **Rail A** (UCA-18 Devanagari + Latin primary/secondary key with NFC Nukta collapse) + **Rail B** (6-bit **Phonetic Akshara Key — PAK** FST mapping both Devanagari `नमस्ते`/`किताब` and Hinglish `namaste`/`kitaab` onto the same phonetic stream for zero-LLM-overhead Spotlight/RAG recall).
- **Target Binaries:** Statically linked into `kira-ai` (`-lm` only) + `kira-compositor` + `kira-ctl nls-check`.
- **Mandatory Trims:** Never allow `pak_key` in auth/dedup/path checks (enforced by distinct C11 types); never mutate display text by stripping ZWNJ/ZWJ (read-only keygen only); zero legacy `iconv` codepages.

---

## 2. `N48` — `CS-RDV`: Capability-Scoped Redacted Diagnostic Views — **Peer Score: 89.5 (`BUILD_NOW`, #2)**

### Layer 1: Local Archive (`nt5src-master.zip` -> `base/ntos/dbgk/`)
- **Paths Inspected:** `dbgkp.h`, `dbgkport.c`, `dbgkproc.c`, `dbgkobj.c` (2,233 LOC), `udbgk.c`.
- **Mechanisms:** `EPROCESS.DebugPort` -> `DEBUG_OBJECT` event queue (`DbgkpQueueMessage`); 1st/2nd-chance exception forwarding (`DbgkForwardException`); full-process freeze (`KeFreezeAllThreads`) before blocking on `ContinueEvent`; synthetic attach via `KeStackAttachProcess` PEB walk; `DbgkpCloseObject` $O(N)$ process walk.
- **Real Failure Modes:**
  1. `DbgkpOpenHandles` unconditionally grants `PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_DUP_HANDLE | PROCESS_CREATE_THREAD` to any debugger.
  2. Per-thread `PS_CROSS_THREAD_FLAGS_HIDEFROMDBG` silently drops debug events.
  3. Non-alertable infinite `ContinueEvent` wait while sibling threads are frozen deadlocks the target process if the debugger hangs.

### Layer 2: 2025–2026 Frontier
- **Linux `ptrace` / `CVE-2026-46333` (May 2026):** Monolithic `__ptrace_may_access` exit race allowed unprivileged local users to steal privileged FDs via `pidfd_getfd()` during `do_exit()` ([Qualys Advisory](https://blog.qualys.com/vulnerabilities-threat-research/2026/05/20/cve-2026-46333-local-root-privilege-escalation-and-credential-disclosure-in-the-linux-kernel-ptrace-path); [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-46333)). `memfd_secret(2)` hides pages from kernel direct-map dumps but lacks a structured diagnostic ABI.
- **macOS / Android:** Binary release-time switches (`com.apple.security.get-task-allow`, `android:debuggable`) force an all-or-nothing choice between zero observability and full heap/code exposure.
- **2026 arXiv:** *IntCC* ([arXiv:2609.35552](https://arxiv.org/html/2609.35552v1), Sept 2026) formalizes the confidentiality-vs-observability wall via IFC-governed stack/summary inspection.

### Layer 3: KiraOS-First Novel Invention (`N48`)
- **Two-Zone Capsule Memory + Non-Freezing Sealed Telemetry Ring (`~520 LOC` trimmed v0.1.0-alpha across `kira-run` + `kira-ctl` + `libkira_diag.a`):**
  - **Zone A (Secret Vault):** `memfd_secret(FD_CLOEXEC)` (fallback `MADV_DONTDUMP | MADV_WIPEONFORK`) with `[secret_va_lo, secret_va_hi)` registered once in `kira-run`.
  - **Zone B (`KiraDiagRing`):** 64 KiB `F_SEAL_SHRINK | F_SEAL_GROW` `memfd` (RW in capsule, RO in `kira-run`) using seqlocked 64-frame slots.
  - **Time-Leased Scopes (`kira_diag_lease_t`):** Bound to `(pidfd, proc_start_ns)` + `timerfd` auto-revoke (hard cap 30s in v0.1). `SIGRTMIN+2` (`sigqueue` with `lease_nonce`) runs an async-signal-safe frame-pointer walker (`-fno-omit-frame-pointer`, `IBT+SHSTK` compatible) that emits `(module_idx, rip_offset)` only—zero GP registers, zero raw stack bytes, zero Zone A pointers, `<50 µs` snapshot, zero target freeze if `kira-ctl` hangs.
- **Mandatory Trims:** Ship only `KDIAG_CAP_META` + `KDIAG_CAP_STACK` in v0.1.0-alpha (defer PMU `KDIAG_CAP_PROFILE` & syscall histograms to avoid PC-timing side channels on crypto capsules); treat `KiraDiagRing` as untrusted input in `kira-run`.

---

## 3. `N45` — `Kira-HorizonDNS`: Horizon-Sealed Capsule DNS & Connect-Bound Egress Leases — **Peer Score: 88.0 (`BUILD_NOW`, #3)**

### Layer 1: Local Archive (`nt5src-master.zip` -> `ds/dns/`)
- **Paths Inspected:** `resolver/server/{local.h,ncache.c,cache.c,hostfile.c,config.c,ops.c,remote.c}`, `dnsapi/{query.c,netinfo.c,send.c,servlist.c,hostfile.c,registry.h,registry.c}`.
- **Mechanisms:** Global 211-bucket unpartitioned `g_HashTable` (1,000-set cap, 86,400 s max positive TTL, 900 s negative TTL); `SendUdpToNextDnsServers` retry schedule `{1,1,2,4,7}` s fanning out to all adapters on Attempt 1+; `WAIT_FOR_NAME_ERROR_ON_ALL` negative confirmation.
- **Real Failure Modes:** Multi-adapter fan-out leaks corporate/VPN hostnames in cleartext to untrusted Wi-Fi resolvers; `fQueryIpMatching = FALSE` & `USE_EDNS = 0` weaken poisoning defense; cache entries lack interface/epoch tags (stale split-horizon up to 24 h).

### Layer 2: 2025–2026 Frontier
- **Linux `systemd-resolved`:** DNSSEC remains disabled by default; `DNSSEC=yes` + `DNSOverTLS=yes` triggered hangs in systemd 257 ([systemd #39105](https://github.com/systemd/systemd/issues/39105)).
- **macOS / Android:** Apple Private Relay remains Safari/Apple-service-scoped and suffered WebKit DNS leak `CVE-2025-43376` ([Apple Support](https://support.apple.com/en-us/125110)); Android Private DNS remains DoT-853-only by default.
- **2026 arXiv:** Cross-RFC formal analysis exposed `AD=1` cross-zone wildcard DNSSEC cache poisoning across 4 major resolvers ([CCS '26 / arXiv:2512.11431](https://arxiv.org/pdf/2512.11431)); host-local cross-app cache poisoning via shared stub resolvers ([CCS '26 / arXiv:2609.09345v2](https://arxiv.org/html/2609.09345v2)).

### Layer 3: KiraOS-First Novel Invention (`N45`)
- **Immutable `horizon_epoch` Table (`kira-init`) + Per-Capsule Zero-Share Resolver & Connect-Bound Egress Leases (`kira-run`, ~1,290 LOC total, zero 7th daemon):**
  - `kira-init` publishes a read-only `memfd` `kira_horizon_table_t` with atomic `horizon_epoch` bumped on netlink/VPN changes.
  - Inside each capsule, `kira-run` serves a private 256-slot slab cache (`127.0.0.53:53`) with strict longest-suffix routing, **zero multi-adapter fan-out**, SPKI-pinned DoT/DoH upstream, and strict bailiwick/zone-cut validation.
  - **Connect-Bound Egress Leases:** Validated `A`/`AAAA`/`HTTPS` answers write `(epoch, expiry_ns, dst_ip, port_mask)` into a per-capsule `cgroup/connect4|6` BPF map (or `seccomp_unotify` connect gate). Hardcoded `8.8.8.8:53`, rogue browser DoH, and RFC 1918 DNS rebinding fail with `EACCES`, and VPN drops invalidate all stale leases in $O(1)$ via `horizon_epoch++`.
- **Mandatory Trims:** Cut local DNSSEC validation and QUIC/DoQ in v0.1.0-alpha (rely on SPKI-pinned DoT/DoH + bailiwick guard); include manifest `net.raw_ip_allow` CIDR hatch and transient user-triggered captive-portal capsule.

---

## 4. `N51` — `EMPOP`: Epoch-Merkle Policy Overlays & Ephemeral CoW Profiles — **Peer Score: 87.0 (`BUILD_NOW`, #4)**

### Layer 1: Local Archive (`nt5src-master.zip` -> `ds/security/gina/userenv/`)
- **Paths Inspected:** `profile/{profile.cpp,hive.cpp,copydir.c}`, `policy/{gpt.cpp,gplist.cpp,gpreg.cpp,gpstate.cpp,gpnotif.cpp}`, `main/iprofile.idl`.
- **Mechanisms:** LSDOU precedence (`pGPONonForcedList` + tail-appended `pGPOForcedList`); `PReg` v1 `Registry.pol` streaming with `**del.`/`**soft.` sentinels; 600 s `EnterCriticalPolicySection` mutex; `RegSaveKey`/`RegRestoreKey` destructive hive overwrite.
- **Real Failure Modes:** **Policy tattooing** (non-reversible drift when GPOs are unlinked); synchronous foreground logon hangs (`dwNoBackgroundPolicy`, blocking LDAP/SYSVOL); **partial-apply corruption** from in-place registry mutation without a commit barrier.

### Layer 2: 2025–2026 Frontier
- **Apple DDM (WWDC26):** Autonomous on-device signed declarations ([Apple Declarations](https://developer.apple.com/documentation/devicemanagement/declarations)), but still projects into mutable `cfprefsd`/plist/TCC stores.
- **Linux `systemd-homed` & ChromeOS Policy Blobs:** Signed JSON user records ([systemd.io/USER_RECORD](https://systemd.io/USER_RECORD/)) and protobuf-signed `PolicyFetchResponse` ([Chromium](https://www.chromium.org/developers/how-tos/enterprise/protobuf-encoded-policy-blobs/)) lack a unified, non-mutating POSIX OS precedence slab.
- **2026 arXiv:** Ahead-of-time non-Turing-complete policy compilation into conflict-free boundary artifacts ([arXiv:2603.27299](https://arxiv.org/html/2603.27299v1), *ActPlane* [arXiv:2606.25189](https://arxiv.org/html/2606.25189)).

### Layer 3: KiraOS-First Novel Invention (`N51`)
- **Non-Mutating `.kpol` Sealed `memfd` Overlay + Ephemeral CoW Profiles (~1,040 LOC across `kira-ctl` [620], `kira-init` [280], `kira-run` [140]):**
  - `kira-ctl` compiles `Local < Fleet < Org < Enforced` offline into a sorted, Ed25519-signed binary slab (`.kpol`) chaining `prev_epoch_sha256` + monotonic `epoch_seq` (coupled to KiraOS `Q5` TPM2 NV anti-rollback).
  - `kira-init` verifies the signature + epoch, loads `.kpol` into an immutable `F_SEAL_SEAL | F_SEAL_WRITE | F_SEAL_SHRINK` `memfd`, swaps the active FD atomically (`<50 µs`), and mounts ephemeral `tmpfs` or encrypted persistent `overlayfs` profiles with `<1 ms` logon (zero network blocking).
  - `effective(key) = lookup(sealed_kpol_slab, key) ?? user_pref(key)` gives **mathematically zero tattooing**; `KPOL_FLAG_KERN` entries project directly into `kira-run` Landlock/cgroupv2 rules at `execve`.
- **Mandatory Trims:** Zero text/JSON parsing or networking inside PID 1 (`kira-init`); cap retained local epochs to a 4-slot ring; fold cleanly as the signed enterprise/ephemeral extension of `N19` `KiraTxConfig`.
