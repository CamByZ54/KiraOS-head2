# Wave 42 Team 4 — Adversarial Security & Bug Audit: Universal Multi-OS Runtime

**Audit Date:** 2026-12-12  
**Scope:** Wave 42 Team 3 Universal Multi-OS Runtime (macOS/iOS dyld4, Multi-ABI Namespace, Android 16 KiB Waydroid/ART, ChromeOS MicroVM)  
**Files Audited:**
- `src/runtime/apple/kira_dyld4_fixups.c` (`include/kira_dyld4_fixups.h`)
- `src/runtime/abi/kira_abins.c` (`include/kira_abins.h`)
- `src/runtime/android/kira_waydroid_art.c` (`include/kira_waydroid_art.h`)
- `src/runtime/vm/kira_cros_mvm.c` (`include/kira_cros_mvm.h`)

**Summary Verdict:** **0 P0**, **4 P1**, **2 P2** findings.  
**Clean Gates Verified:** 0 B static `.bss` across all 4 files; no integer overflows or off-by-one NUL/bounds bugs; FairPlay fail-closed gate (`kira_dyld4_check_fairplay_failclosed`) holds; `O_NOFOLLOW` checks hold across all three policy gates.

---

## P1 Findings (High — Security Policy / Isolation Bypass)

### P1-1: Fail-Open `LD_PRELOAD` / `DYLD_INSERT_LIBRARIES` Bypass via >256 `envp` Entries
- **Location:** `src/runtime/abi/kira_abins.c:112-131` (`abins_env_is_clean`)
- **Mechanism:** `KIRA_ABINS_MAX_ENV_SCAN` is `256u`. When `env_count > KIRA_ABINS_MAX_ENV_SCAN`, lines 117–119 silently clamp `limit = KIRA_ABINS_MAX_ENV_SCAN`, skip entries `256..env_count-1`, and return `true`. When `env_count == 0u` (NULL-terminated scan), the loop stops at `i == 256` without verifying that a `NULL` terminator was encountered, and returns `true`. Placing 256 benign environment variables ahead of `LD_PRELOAD=...` or `DYLD_INSERT_LIBRARIES=...` completely bypasses `KIRA_ABINS_ERR_ENV_INJECT`.
- **Exact Fix:** Fail closed whenever `envp` exceeds `KIRA_ABINS_MAX_ENV_SCAN` entries:
```c
static bool abins_env_is_clean(const char *const *envp, size_t env_count) {
    if (envp == NULL) {
        return true;
    }
    if (env_count > KIRA_ABINS_MAX_ENV_SCAN) {
        return false; /* fail-closed on oversized envp */
    }
    size_t limit = (env_count > 0u) ? env_count : KIRA_ABINS_MAX_ENV_SCAN;
    bool saw_null = false;
    for (size_t i = 0u; i < limit; ++i) {
        const char *e = envp[i];
        if (e == NULL) {
            saw_null = true;
            break;
        }
        if (abins_env_matches_var(e, "LD_PRELOAD", 10u) ||
            abins_env_matches_var(e, "DYLD_INSERT_LIBRARIES", 21u)) {
            return false;
        }
    }
    if (env_count == 0u && !saw_null && envp[KIRA_ABINS_MAX_ENV_SCAN] != NULL) {
        return false; /* fail-closed: more than KIRA_ABINS_MAX_ENV_SCAN entries */
    }
    return true;
}
```

### P1-2: 16 KiB Page-Boundary Overlap & `p_align` Congruence Bypass in ELF64 Audit
- **Location:** `src/runtime/android/kira_waydroid_art.c:249-299` (`kira_wart_audit_elf16k`)
- **Mechanism:**
  1. **Cross-segment 16 KiB page overlap:** Lines 276–281 validate each `PT_LOAD` segment in isolation (`p_align >= 16384`, power-of-two, `(p_offset % 16384) == (p_vaddr % 16384)`). Two `PT_LOAD` segments with conflicting permissions (e.g., RX `[0x0000, 0x1000)` and RW `[0x2000, 0x4000)`) both with `p_align = 16384` and `p_offset == p_vaddr` pass with `dex2oat_ready = true`, yet share the same 16 KiB virtual page `[0x0000, 0x4000)` (causing 16 KiB Bionic/ART load failure or W^X permission collision).
  2. **Congruence checked mod 16 KiB instead of mod `p_align`:** When `p_align > 16384` (e.g., 64 KiB), `(p_offset % p_align) != (p_vaddr % p_align)` is not rejected if both are congruent mod 16 KiB.
- **Exact Fix:**
  1. Replace `(p_offset % KIRA_WART_PAGE_16K) != (p_vaddr % KIRA_WART_PAGE_16K)` with `(p_offset & (p_align - 1ULL)) != (p_vaddr & (p_align - 1ULL))` (after checking `p_align >= KIRA_WART_PAGE_16K && wart_is_pow2_u64(p_align)`).
  2. Track non-empty `PT_LOAD` 16 KiB page spans on the stack (`uint64_t load_lo[KIRA_WART_MAX_PHNUM], load_hi[KIRA_WART_MAX_PHNUM]`; 0 B `.bss`) with overflow-safe `align_up_16k`, and set `rep.pt_load_ok = false` if any two `PT_LOAD` segments overlap (`lo < prev_hi && prev_lo < hi`).

### P1-3: Stale vBoot Verification Persists Across `rootfs_path` Re-Gating / Slot Fallback
- **Location:** `src/runtime/vm/kira_cros_mvm.c:153-174` (`kira_mvm_cap_gate`), `221-242` (`kira_mvm_vboot_fallback_slot`)
- **Mechanism:** When `kira_mvm_cap_gate` is invoked on an already-active `slot`, lines 163–169 overwrite `guest->rootfs_path`, `guest->ram_mib`, and `guest->open_flags`, but leave `guest->vboot.verified` and `guest->vboot.dm_verity_ok` untouched. Re-gating a previously verified slot with a different, unverified `rootfs_path` inherits `vboot.verified == 1u` and `vboot.dm_verity_ok == 1u`. Similarly, `kira_mvm_vboot_fallback_slot` clears `vboot->verified = 0u` at line 229 but leaves `vboot->dm_verity_ok` set across an A/B slot switch.
- **Exact Fix:**
  - In `kira_mvm_cap_gate` (at line 169): unconditionally clear `guest->vboot.verified = 0u; guest->vboot.dm_verity_ok = 0u;` whenever a slot is gated/re-gated.
  - In `kira_mvm_vboot_fallback_slot` (at line 229): add `vboot->dm_verity_ok = 0u;`.

### P1-4: XML Entity / CDATA Smuggling Bypass in Entitlement Verifier
- **Location:** `src/runtime/apple/kira_dyld4_fixups.c:490-531` (`kira_dyld4_verify_entitlements`)
- **Mechanism:** Lines 518–528 use raw byte-substring matching (`kira_dyld4_mem_contains`) for `com.apple.private.skip-library-validation` and `get-task-allow`. Any standard XML plist parser downstream decodes numeric character references (e.g., `get-task-&#x61;llow`), XML entities (`<!ENTITY ...>`), or CDATA splits (`<![CDATA[...]]>`), bypassing the raw substring gate while granting the forbidden entitlement.
- **Exact Fix:** In the byte scan loop at lines 511–515, reject `&` (character/entity references) and `<!` (DOCTYPE/ENTITY/CDATA/comments) fail-closed with `KIRA_DYLD4_ERR_ENTITLEMENT`:
```c
for (i = 0U; i < entitlements_len; i++) {
    if (entitlements_xml[i] == '\0' || entitlements_xml[i] == '&') {
        return KIRA_DYLD4_ERR_ENTITLEMENT;
    }
    if (entitlements_xml[i] == '<' && (i + 1U) < entitlements_len &&
        entitlements_xml[i + 1U] == '!') {
        return KIRA_DYLD4_ERR_ENTITLEMENT;
    }
}
```

---

## P2 Findings (Medium / Hardening)

### P2-1: `max_imports == 0` Fail-Open Ordinal Footgun & Unanchored Relative `bundle_root`
- **Location:** `src/runtime/apple/kira_dyld4_fixups.c:276` (`kira_dyld4_decode_ptr64`), `460-486` (`kira_dyld4_verify_bundle_confinement`)
- **Mechanism:**
  1. Line 276 (`if (dec.is_bind && max_imports > 0U && dec.ordinal >= max_imports)`) treats `max_imports == 0U` as "skip check". Passing `hdr.imports_count` directly from a Mach-O with `imports_count == 0` (permitted by `kira_dyld4_parse_fixups_header`) silently allows arbitrary bind ordinals.
  2. `kira_dyld4_verify_bundle_confinement` does not require `bundle_root[0] == '/'` (allowing relative `"Demo.app"` or bare `".app"`) and does not reject ASCII DEL (`0x7FU`) in `bundle_root` or `rel_path`.
- **Exact Fix:** Require `bundle_root[0] == '/'` and reject `c == 0x7FU` in `kira_dyld4_verify_bundle_confinement`; use a dedicated sentinel (e.g., `UINT32_MAX`) if callers need unchecked ordinals so `max_imports == 0U` rejects bind pointers.

### P2-2: Permissive Directory/Control-Character Paths in `abins_path_is_confined` and `validate_rootfs_path`
- **Location:** `src/runtime/abi/kira_abins.c:133-161` (`abins_path_is_confined`), `src/runtime/vm/kira_cros_mvm.c:12-54` (`validate_rootfs_path`)
- **Mechanism:** `abins_path_is_confined` accepts bare `"/"`, trailing `'/'`, consecutive `"//"`, control characters (`< 0x20`, `0x7F`), and has no upper path-length bound. `validate_rootfs_path` accepts `"//"` and trailing `'/'` (directory paths instead of image files).
- **Exact Fix:** Reject `len <= 1`, trailing `'/'`, consecutive `"//"`, and control bytes (`< 0x20u || == 0x7Fu`) in both helpers, and enforce a bounded max length (e.g., 4096) in `abins_path_is_confined`.

---

## Verified Clean Security Controls

| Audit Check | Status | Evidence |
|---|---|---|
| **Static `.bss` (0 B)** | **PASS** | Zero file-scope or function-scope mutable/zero-init `static` variables across all 4 `.c` files (only `static const char[]` in `.rodata` in `kira_dyld4_fixups.c:493-494,696-703`). |
| **Integer Overflows** | **PASS** | Overflow-checked arithmetic in `kira_dyld4_parse_fixups_header:174-188`, `kira_dyld4_decode_ptr64:282-287`, `kira_wart_audit_elf16k:233-235,259-261,283`, and `sat_add_u64`/`kira_mvm_balloon_step:268-294`. |
| **Off-by-One NUL / Bounds** | **PASS** | Bounded lengths and NUL termination verified in `kira_abins_register_lib:225-255`, `kira_wart_init:148-150`, `wart_path_is_clean:63-94`, and `validate_rootfs_path:20-53` + `kira_mvm_cap_gate:163-164`. |
| **FairPlay Fail-Closed Gate** | **PASS** | `kira_dyld4_check_fairplay_failclosed:346-433` rejects non-Mach-O64 magic, truncated/misaligned load commands, and scans all `ncmds` without early `break` on `cryptid == 0`, blocking multi-command smuggling. |
| **`O_NOFOLLOW` Enforcement** | **PASS** | Mandatory `O_NOFOLLOW` bit check verified in `kira_dyld4_verify_bundle_confinement:443`, `kira_abins_validate_open_policy:314`, and `kira_mvm_cap_gate:134`. |
