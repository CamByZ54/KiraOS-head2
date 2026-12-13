# KiraOS Clean-Room Engineering RFC — Wave 19 (`RFC-W19`)
**Version Target:** `v0.1.0-alpha` (strictly honest versioning — zero fake bumps)  
**Synthesis Scope:** Strictly **delta-only** clean-room cross-check of **Research Wave 8 (Notes `22`–`24`: Power Management/ACPI/S0ix, RPC/COM/Named Pipes/IPC, Multi-User Sessions/Winlogon/Seatd/Lock)** + previously un-audited live C11 modules across Teams 1–4. Zero overlap with `RFC-W17` or `RFC-W18`.  
**Clean-Room Policy:** Zero proprietary source code copied. Every finding is verified against live KiraOS `v0.1.0-alpha` C11 source files and line numbers.

---

## 1. Executive Summary Matrix

| Proposal ID | Owner | Primary Modules (`src/` / `include/`) | Core Gap / Risk Addressed | Verification Gate |
| :--- | :--- | :--- | :--- | :--- |
| **RFC-W19-T1-A** | Team 1 (Power/HW) | `kira_acpi.c`, `kira_power.c`, `kira_usbc.c` | Raw `fopen` sysfs symlink/clobber TOCTOU; missing `/sys/power/wakeup_count` & `dm-crypt` S4 gate; `kira_usbc` negative/trailing-garbage parse & `uint32_t` truncation | Symlink mock sysfs + S4 fallback + UBSan tests |
| **RFC-W19-T1-B** | Team 1 (Time/Thermal) | `kira_rtc.c`, `kira_ntp.c`, `kira_idle.c`, `kira_charge.c`, `kira_fan.c` | `NaN`/`Inf` float-to-`int64_t` UB & alarm overflow in `kira_rtc`; `T2==0` & negative-RTT accept in `kira_ntp`; `ttl_ms` wrap turning timed inhibitor permanent in `kira_idle`; EMA/thermal overflow | UBSan/ASan boundary unit tests |
| **RFC-W19-T2-A** | Team 2 (Session/Lock) | `kira_wayland_layer.c`, `kira_hotkey.c`, `kira_wm.c` | No fail-closed session-lock isolation in layer-shell; zero-size `OVERLAY` kbd hijack; SAS (`Super+L`) blockable when `suspended`; hotkey release/repeat leak; `int32_t` WM overflow | Session-lock & reserved-SAS unit tests |
| **RFC-W19-T2-B** | Team 2 (IME/Monitors/VT) | `kira_wayland_input_method.c`, `kira_monitors.c`, `kira_vt.c` | Password/PIN plaintext retained in `last_commit_string` & stale preedit; mid-UTF-8 truncation; `int64_t` `dx*dx` UB in `kira_monitors`; `ESC[65536S` truncation & missing `CAN`/`SUB` in `kira_vt` | IME secret-wipe + UBSan monitor + VT tests |
| **RFC-W19-T3-A** | Team 3 (IPC/Wire) | `kira_dbus_bridge.c`, `kira_dbus_xml.c`, `kira_wayland_proto.c` | Duplicate D-Bus headers, unvalidated paths/sigs, wire-trusted `SENDER`; XML silent truncation, DTD subset DoS, nested-tag corruption; Wayland reader no-rollback, embedded NUL, `NaN` fixed UB, `wl_display` ID hijack | Wire-parser adversarial unit tests |
| **RFC-W19-T3-B** | Team 3 (Bus/Drop) | `kira_bus.c`, `kira_drop.c` | Reentrant `kira_bus_reset()` `dispatch_depth` underflow to `0xFFFFFFFFU`; `kira_drop` infinite `RESUME`/0-byte `DATA` DoS, CRC reset bug, dotfile/Bidi filenames & missing `O_NOFOLLOW` `openat` | Reentrancy + KiraDrop DoS/symlink tests |
| **RFC-W19-T4-A** | Team 4 (KiraAI Transport) | `kira_jsonrpc.c`, `kira_wsock.c`, `kira_sse.c`, `kira_prompt.c` | JSON-RPC dup-key/`\u0000` smuggling & `SIZE_MAX` wrap; WebSocket CRLF injection, missing RFC 6455 masking role & 4-EiB stall; SSE fault-latch/pinning; `<tool_response name="...">` bypass | Transport & prompt injection unit tests |
| **RFC-W19-T4-B** | Team 4 (KiraAI Runtime) | `kira_kvcache.c`, `kira_sampler.c`, `kira_rag_index.c` | Prefix-cache poisoning (missing `is_cached` COW & premature zero-KV publish); `NaN` temp/`min_p`/all-`NaN` logits & zero-RNG collapse in `kira_sampler`; RRF zero-match pollution in `kira_rag_index` | KV-cache coherency + sampler + RAG tests |

---

## 2. Adversarial Self-Q&A (Where KiraOS Wins vs. Over-Engineering to Avoid)

- **Where KiraOS (`v0.1.0-alpha`) Already Beats NT 3.5/Win2K/NT 5.x (Notes 22–24):**
  - **Power:** Linux `device_link` DAGs + zero-heap `kira_acpi`/`kira_idle` bounded TTL inhibitors eliminate NT `Po*` IRP deadlocks and leaked `PoSetSystemState` locks.
  - **Sessions:** Headless `kira-init` daemons + Ring-3 Wayland compositor + out-of-process auth/FIDO2 eliminate `Session 0` shatter attacks and in-process `SYSTEM` `GINA` DLLs.
  - **IPC/RPC:** Zero-heap wire parsers + `AF_UNIX`/`0600`/`SO_PEERCRED` + `SCM_RIGHTS` eliminate `NPFS` token impersonation and Turing-complete `NDR20`/`NDR64` cyclic pointer-graph VMs.
- **Over-Engineering to Explicitly Avoid:**
  - No userspace ACPI AML interpreter, custom `hiberfil.sys` format, or userspace CPU P-state polling loop.
  - No kernel `/dev/tty`/`VT_SETMODE` ioctls inside `src/kira_vt.c` (keep pure terminal emulator), no NT Window Station/GINA plugin loader, and no multi-seat RDP multiplexing in `v0.1.0-alpha`.
  - No full D-Bus daemon, Expat/libxml2 DTD engine, custom TLS inside `kira_drop.c`, RFC 6455 permessage-deflate, or HNSW graph rewrite inside flat `kira_rag_index.c`.

---

## 3. Concrete Clean-Room Delta Proposals

### Team 1 — Power, Thermal & Timekeeping Hardening (`Note 22`)

#### `RFC-W19-T1-A`: Hardened Sysfs I/O, Strict Numeric Parsing & Atomic S0ix/S4 Gate
- **Target Files:** `src/kira_acpi.c` (`:55-80, 535, 605, 612-685`), `include/kira_acpi.h`, `src/kira_power.c` (`:54-100, 376, 437-448`), `src/kira_usbc.c` (`:29-114, 227-235`)
- **Fixes & APIs:**
  1. Remove raw `fopen()` sysfs reads/writes in `kira_acpi.c`, `kira_power.c`, and `kira_usbc.c`; route all through `open(O_NOFOLLOW | O_CLOEXEC)` + `fstat(S_ISREG)` (no `O_CREAT | O_TRUNC` on existing sysfs writes).
  2. Add `kira_acpi_write_wakeup_count()` (atomic `/sys/power/wakeup_count` race guard before `mem`/`freeze`) and `kira_acpi_s4_precondition_ok(dir, swap_dm_crypt, lockdown_active)` degrading unsafe S4/critical-battery hibernation to `KIRA_ACPI_ACTION_POWEROFF`.
  3. Reject negative strings & trailing garbage in `kira_usbc.c` sysfs parsers, saturate wattage at `UINT32_MAX`, and range-check `int64_t` casts in `kira_power.c`.

#### `RFC-W19-T1-B`: Arithmetic/Float-UB Elimination & Deterministic Wake/Thermal Bounds
- **Target Files:** `src/kira_rtc.c` (`:442-455, 532-535, 660-663, 739-768, 817-826`), `src/kira_ntp.c` (`:276-324`), `src/kira_idle.c` (`:470, 590-595, 647-695`), `src/kira_charge.c` (`:62-82, 128-147, 404-405`), `src/kira_fan.c` (`:29-40, 390-396`)
- **Fixes & APIs:**
  1. `kira_rtc.c`: Reject `!isfinite()` / extreme drift PPM before `(int64_t)` casts, use overflow-checked alarm advance in `kira_rtc_alarm_fire()`, and guard `next_id` wraparound against active slot collisions.
  2. `kira_ntp.c`: Reject `receive_ts == 0` (`T2`) and `delay_us < 0` with `KIRA_NTP_ERR_BAD_PACKET`.
  3. `kira_idle.c`: Saturate `now_ms + ttl_ms` at `UINT64_MAX`, saturate `inhibit_total_count()` at `UINT32_MAX`, and honor finite `expires_at_ms` in `kira_idle_time_until_next_ms()`.
  4. `kira_charge.c` & `kira_fan.c`: Compute hysteresis recovery temps in `int64_t`, enforce physical thermal/EMA bounds, and classify `applied_pwm == 0U` as `KIRA_FAN_STATE_OFF`.

---

### Team 2 — Session Lock, Reserved SAS & Compositor/IME Hygiene (`Note 24`)

#### `RFC-W19-T2-A`: Fail-Closed Session-Lock & Reserved SAS Boundary
- **Target Files:** `include/kira_wayland_layer.h`, `src/kira_wayland_layer.c` (`:113-126, 182-213, 429-516`), `include/kira_hotkey.h`, `src/kira_hotkey.c` (`:237-255, 493-496, 697-720`), `include/kira_wm.h`, `src/kira_wm.c` (`:112-115, 204-207, 463-497`)
- **Fixes & APIs:**
  1. `kira_wayland_layer`: Add fail-closed session-lock filtering (only mapped non-zero lock surface gets focus/hit-test/paint while locked; unmap -> blank/`NULL`), require `geometry.w > 0 && geometry.h > 0` in `select_exclusive_kbd()`, and reject negative margins.
  2. `kira_hotkey`: Add `KIRA_HOTKEY_FLAG_RESERVED (1U << 3)` so SAS/lock chords fire even when `suspended == true` and resist `unregister`/`rebind`/`clear`; consume matching release/repeat edges on non-passthrough hotkeys; check ID collisions on wrap.
  3. `kira_wm`: Export `kira_wm_revoke_focus_and_drag()` for atomic lock/VT-switch revocation; promote `point_in_rect()` and drag math to `int64_t` with clamping.

#### `RFC-W19-T2-B`: IME Secret/UTF-8 Hygiene & Monitor/VT Overflow Hardening
- **Target Files:** `src/kira_wayland_input_method.c` (`:48-79, 624-633, 683-690, 832-838, 1010-1019, 1165-1188`), `src/kira_monitors.c` (`:475-478, 562-564`), `include/kira_vt.h`, `src/kira_vt.c` (`:314-323, 600-643`)
- **Fixes & APIs:**
  1. `kira_wayland_input_method`: Never store committed text in `last_commit_string` when `is_composition_inhibited()`; volatile-wipe buffers on `leave()`; cancel preedit on transition to `PASSWORD`/`PIN` or `DIRECT`; truncate preedit/commit on valid UTF-8 boundaries and validate `surrounding_text` backspace/delete bounds.
  2. `kira_monitors`: Compute squared cursor distance in unsigned `__uint128_t` (eliminating signed `int64_t` `dx*dx` UB) and saturate bounding box at `UINT32_MAX`.
  3. `kira_vt`: Clamp `SU`/`SD` `n` to `vt->rows`, add `bool csi_unsupported` for private prefixes (`>`, `<`, `=`) & intermediate bytes, and abort CSI/OSC on `CAN`/`SUB` (`0x18`/`0x1A`).

---

### Team 3 — Fail-Closed IPC/Wire Parsers & KiraDrop Hardening (`Note 23`)

#### `RFC-W19-T3-A`: D-Bus Bridge, D-Bus XML & Wayland Wire-Protocol Hardening
- **Target Files:** `include/kira_dbus_bridge.h`, `src/kira_dbus_bridge.c` (`:249-442, 675, 737-834`), `include/kira_dbus_xml.h`, `src/kira_dbus_xml.c` (`:54-87, 169-349, 371-685`), `include/kira_wayland_proto.h`, `src/kira_wayland_proto.c` (`:40-61, 298-377, 432, 494-497, 544, 616-688`)
- **Fixes & APIs:**
  1. `kira_dbus_bridge`: Reject duplicate header fields, unknown flags (`> 0x07U`), `body_len > 65536U`, `unix_fds > 16U`; add strict `validate_object_path()` & `validate_signature()`; require explicit allowlisted portal mapping; add `kira_dbusb_stamp_peer_sender()` from `SO_PEERCRED`.
  2. `kira_dbus_xml`: Enforce `KIRA_DXML_MAX_INPUT_BYTES (65536U)`, reject embedded `'\0'` & internal DTD subsets `[...]`, fail closed on tag/attr/entity overflow, reject nested `<interface>`/`<method>`, and overflow-check `dxml_parse_u32`.
  3. `kira_wayland_proto`: Rollback `r->pos` on `get_string`/`get_array` errors, reject embedded NULs in strings, guard `NaN`/clamp `fixed` conversions, forbid unbinding/overwriting `wl_display` (`id == 1`), enforce client `new_id` in `[2, 0xFEFFFFFFu]`, and reject `version == 0`.

#### `RFC-W19-T3-B`: `kira_bus` Reentrancy & `kira_drop` DoS/Symlink Hardening
- **Target Files:** `include/kira_bus.h`, `src/kira_bus.c` (`:156-158, 198-215, 282-286, 403-406`), `include/kira_drop.h`, `src/kira_drop.c` (`:135-291, 732-745, 916, 1035-1137, 1225-1230`)
- **Fixes & APIs:**
  1. `kira_bus`: Reject `kira_bus_reset()` with `KIRA_BUS_ERR_RECURSION_LIMIT` when `dispatch_depth > 0U`; skip active IDs on `next_sub_id` wraparound.
  2. `kira_drop`: Reject leading-dot hidden files, Bidi override bytes, and space-padded reserved stems (`"CON .txt"`); add `kira_drop_open_recv_file(dirfd, filename, &fd)` using `openat(..., O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600)`; verify `transfer_id` before counting `crc_errors++`; enforce `max_retries` on `RESUME` and offset mismatches; reject 0-byte `DATA` frames when `remaining > 0`; reset `running_crc_state` on `request_resume(..., 0)`.

---

### Team 4 — KiraAI Transport, Prompt & Inference Runtime Coherency (`Note 23`)

#### `RFC-W19-T4-A`: JSON-RPC, WebSocket, SSE & Prompt Boundary Hardening
- **Target Files:** `include/kira_jsonrpc.h`, `src/kira_jsonrpc.c`, `include/kira_wsock.h`, `src/kira_wsock.c`, `include/kira_sse.h`, `src/kira_sse.c`, `src/kira_prompt.c`
- **Fixes & APIs:**
  1. `kira_jsonrpc`: Reject `\u0000`/invalid UTF-8 in `jcur_scan_string()`, reject duplicate keys in `find_object_field_span()` & unknown keys in `kira_mcp_parse_tool_call()`, guard `SIZE_MAX` wrap in `frame_encode()`, cap header scan at `4096U` in `frame_decode()`.
  2. `kira_wsock`: Reject CRLF/control chars in handshake builders, cap handshake headers at `8192U`, reject duplicate mandatory headers, validate 24-char Base64 `Sec-WebSocket-Key`, and add `kira_wsock_decode_frame_ex()` enforcing RFC 6455 masking role & failing fast on oversized `payload_len` before `ERR_INCOMPLETE`.
  3. `kira_sse`: Add `faulted` latch clearing partial buffers on overflow, cap `event_buf` (`256U`) & `id_buf` (`1024U`), shrink idle buffers > 64 KiB, add `kira_sse_feed_ex(..., &consumed)`, and reject embedded `'\0'` in `format_event_n()`.
  4. `kira_prompt`: Prefix-match `<tool_response` (`>` or whitespace) + `<tool_call>`/`</tool_call>`/`<|python_tag|>`; check `sb.overflow` on `out == NULL` sizing calls; emit Gemma system block before leading `KIRA_ROLE_TOOL`.

#### `RFC-W19-T4-B`: KV-Cache Coherency, Sampler Numerical Safety & RAG RRF Gating
- **Target Files:** `include/kira_kvcache.h`, `src/kira_kvcache.c`, `src/kira_sampler.c`, `src/kira_rag_index.c`
- **Fixes & APIs:**
  1. `kira_kvcache`: Trigger COW on `refcount > 1U || is_cached` in `write_block_data()` & `write_kv_f32()`; add `kira_kvc_seq_seal_prefix()` so backing-memory blocks publish to the prefix hash table only after KV tensors are written; validate consistent `(num_layers, kv_dim)`.
  2. `kira_sampler`: Reject non-finite `temperature`/`min_p`/`rep_penalty`, `min_p` outside `[0,1]`, `rep_penalty <= 0`, and all-`NaN`/`-Inf` logits with `KIRA_SAMPLER_INVALID_TOKEN`; guard `malloc` size overflow; auto-seed zeroed `kira_sampler_rng_t`.
  3. `kira_rag_index`: Only add BM25 RRF when `n_terms > 0 && bm25_score > 0.0f` and vector RRF when `vec_dim` matches & `vec_norm > eps`; increment `total_tokens` only for indexed terms; truncate `add_doc()` on valid UTF-8 boundaries.

---

## 4. Queue Priority & Global Acceptance Bar
- **Queue Order**: Complete remaining `RFC-W17` + `RFC-W18` for Teams 1 & 2, then execute `RFC-W19` across Teams 1–4.
- **Acceptance Bar**: `make clean && make all` **0 warnings** (`-std=c11 -O2 -Wall -Wextra -Werror`), `make qa` **100% PASS (0 FAIL, 0 SKIP)**, Security Gate **0 FAIL**, and UBSan/ASan clean on all new regression tests.
