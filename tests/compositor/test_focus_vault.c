#include "kira_focus_vault.h"

#include <stdio.h>

static int test_normal_focus_switch(void) {
    kira_focus_vault_t fv;
    if (kira_fv_init(&fv, 100ULL) != KIRA_FV_OK) {
        return 1;
    }
    if (kira_fv_register_surface(&fv, 1U, KIRA_FOCUS_TIER_SYSTEM, KIRA_FV_FLAG_CAN_SECURE_VAULT) != KIRA_FV_OK ||
        kira_fv_register_surface(&fv, 2U, KIRA_FOCUS_TIER_APP, KIRA_FV_FLAG_NONE) != KIRA_FV_OK ||
        kira_fv_register_surface(&fv, 3U, KIRA_FOCUS_TIER_SANDBOX, KIRA_FV_FLAG_NONE) != KIRA_FV_OK ||
        kira_fv_register_surface(&fv, 4U, KIRA_FOCUS_TIER_APP, KIRA_FV_FLAG_BACKGROUND_ONLY) != KIRA_FV_OK) {
        return 2;
    }
    /* Duplicate registration must fail */
    if (kira_fv_register_surface(&fv, 2U, KIRA_FOCUS_TIER_APP, KIRA_FV_FLAG_NONE) != KIRA_FV_ERR_DUPLICATE) {
        return 3;
    }
    /* Switch focus between APP and SANDBOX */
    if (kira_fv_request_focus(&fv, 2U, 110ULL) != KIRA_FV_OK || fv.focused_surface_id != 2U) {
        return 4;
    }
    if (kira_fv_request_focus(&fv, 3U, 120ULL) != KIRA_FV_OK || fv.focused_surface_id != 3U) {
        return 5;
    }
    /* Background-only surface cannot steal focus */
    if (kira_fv_request_focus(&fv, 4U, 130ULL) != KIRA_FV_ERR_DENIED_POLICY ||
        fv.focused_surface_id != 3U || fv.denied_steals != 1ULL) {
        return 6;
    }
    return 0;
}

static int test_secure_vault_focus_steal_denial(void) {
    kira_focus_vault_t fv;
    if (kira_fv_init(&fv, 500ULL) != KIRA_FV_OK) {
        return 1;
    }
    if (kira_fv_register_surface(&fv, 100U, KIRA_FOCUS_TIER_SYSTEM, KIRA_FV_FLAG_CAN_SECURE_VAULT) != KIRA_FV_OK ||
        kira_fv_register_surface(&fv, 200U, KIRA_FOCUS_TIER_APP, KIRA_FV_FLAG_CAN_SECURE_VAULT) != KIRA_FV_OK ||
        kira_fv_register_surface(&fv, 201U, KIRA_FOCUS_TIER_APP, KIRA_FV_FLAG_NONE) != KIRA_FV_OK ||
        kira_fv_register_surface(&fv, 300U, KIRA_FOCUS_TIER_SANDBOX, KIRA_FV_FLAG_NONE) != KIRA_FV_OK) {
        return 2;
    }

    /* Sandbox and unprivileged App cannot enter secure vault */
    if (kira_fv_enter_secure_vault(&fv, 300U, 510ULL, 1000ULL) != KIRA_FV_ERR_DENIED_TIER) {
        return 3;
    }
    if (kira_fv_enter_secure_vault(&fv, 201U, 515ULL, 1000ULL) != KIRA_FV_ERR_DENIED_POLICY) {
        return 4;
    }

    /* Authorized App enters secure vault (e.g., password prompt) */
    if (kira_fv_request_focus(&fv, 201U, 520ULL) != KIRA_FV_OK) {
        return 5;
    }
    if (kira_fv_enter_secure_vault(&fv, 200U, 530ULL, 2000ULL) != KIRA_FV_OK ||
        !fv.secure_vault_active || fv.focused_surface_id != 200U) {
        return 6;
    }

    /* Lower/peer surfaces cannot steal focus or hijack the vault */
    uint64_t steals_before = fv.denied_steals;
    if (kira_fv_request_focus(&fv, 300U, 540ULL) != KIRA_FV_ERR_DENIED_VAULT ||
        kira_fv_request_focus(&fv, 201U, 545ULL) != KIRA_FV_ERR_DENIED_VAULT ||
        kira_fv_exit_secure_vault(&fv, 300U) != KIRA_FV_ERR_DENIED_VAULT) {
        return 7;
    }
    if (fv.denied_steals != steals_before + 3ULL || fv.focused_surface_id != 200U) {
        return 8;
    }

    /* SYSTEM tier (e.g., lock screen / Spotlight Vault) may preempt APP vault */
    if (kira_fv_enter_secure_vault(&fv, 100U, 550ULL, 2000ULL) != KIRA_FV_OK ||
        fv.vault_owner_id != 100U || fv.focused_surface_id != 100U) {
        return 9;
    }
    /* APP cannot preempt SYSTEM vault */
    if (kira_fv_enter_secure_vault(&fv, 200U, 560ULL, 1000ULL) != KIRA_FV_ERR_DENIED_VAULT) {
        return 10;
    }
    if (kira_fv_exit_secure_vault(&fv, 100U) != KIRA_FV_OK ||
        fv.secure_vault_active || fv.focused_surface_id != 201U) {
        return 11;
    }
    return 0;
}

static int test_keystroke_routing_isolation(void) {
    kira_focus_vault_t fv;
    if (kira_fv_init(&fv, 2000ULL) != KIRA_FV_OK) {
        return 1;
    }
    if (kira_fv_register_surface(&fv, 11U, KIRA_FOCUS_TIER_SYSTEM, KIRA_FV_FLAG_CAN_SECURE_VAULT) != KIRA_FV_OK ||
        kira_fv_register_surface(&fv, 22U, KIRA_FOCUS_TIER_APP, KIRA_FV_FLAG_ALLOW_IME) != KIRA_FV_OK ||
        kira_fv_register_surface(&fv, 33U, KIRA_FOCUS_TIER_SANDBOX, KIRA_FV_FLAG_NONE) != KIRA_FV_OK) {
        return 2;
    }
    if (kira_fv_request_focus(&fv, 22U, 2010ULL) != KIRA_FV_OK) {
        return 3;
    }

    kira_fv_key_event_t key_a = { .keycode = 30U, .modifiers = 0U, .kind = KIRA_FV_KEY_NORMAL, .pressed = true };
    kira_fv_key_event_t ime_ev = { .keycode = 31U, .modifiers = 0U, .kind = KIRA_FV_KEY_IME, .pressed = true };
    kira_fv_route_result_t res;

    /* Normal routing delivers only to focused surface; snooper is blocked */
    if (kira_fv_route_key_event(&fv, KIRA_FV_SURFACE_NONE, &key_a, 2020ULL, &res) != KIRA_FV_OK ||
        !res.delivered || res.target_surface_id != 22U) {
        return 4;
    }
    if (kira_fv_route_key_event(&fv, 33U, &key_a, 2025ULL, &res) != KIRA_FV_ERR_DENIED_POLICY ||
        res.delivered) {
        return 5;
    }
    /* IME works outside secure vault */
    if (kira_fv_route_key_event(&fv, 22U, &ime_ev, 2030ULL, &res) != KIRA_FV_OK ||
        !res.delivered || res.ime_suppressed) {
        return 6;
    }

    /* Enter secure vault on SYSTEM surface 11 */
    if (kira_fv_enter_secure_vault(&fv, 11U, 2040ULL, 3000ULL) != KIRA_FV_OK) {
        return 7;
    }
    /* Default route goes exclusively to vault owner 11 */
    if (kira_fv_route_key_event(&fv, KIRA_FV_SURFACE_NONE, &key_a, 2050ULL, &res) != KIRA_FV_OK ||
        !res.delivered || res.target_surface_id != 11U) {
        return 8;
    }
    /* Previously focused APP (22) and SANDBOX (33) are blocked from keystrokes */
    if (kira_fv_route_key_event(&fv, 22U, &key_a, 2055ULL, &res) != KIRA_FV_ERR_DENIED_VAULT ||
        res.delivered ||
        kira_fv_route_key_event(&fv, 33U, &key_a, 2060ULL, &res) != KIRA_FV_ERR_DENIED_VAULT ||
        res.delivered) {
        return 9;
    }
    /* IME events are suppressed while vault is active */
    if (kira_fv_route_key_event(&fv, 11U, &ime_ev, 2065ULL, &res) != KIRA_FV_ERR_DENIED_VAULT ||
        res.delivered || !res.ime_suppressed) {
        return 10;
    }
    return 0;
}

static int test_grab_lease_timeout_autorelease(void) {
    kira_focus_vault_t fv;
    if (kira_fv_init(&fv, 10000ULL) != KIRA_FV_OK) {
        return 1;
    }
    if (kira_fv_register_surface(&fv, 50U, KIRA_FOCUS_TIER_SYSTEM, KIRA_FV_FLAG_CAN_SECURE_VAULT) != KIRA_FV_OK ||
        kira_fv_register_surface(&fv, 60U, KIRA_FOCUS_TIER_APP, KIRA_FV_FLAG_NONE) != KIRA_FV_OK) {
        return 2;
    }
    if (kira_fv_request_focus(&fv, 60U, 10010ULL) != KIRA_FV_OK) {
        return 3;
    }
    /* Enter vault with 1000 ms lease -> expires at 11020 ms */
    if (kira_fv_enter_secure_vault(&fv, 50U, 10020ULL, 1000ULL) != KIRA_FV_OK) {
        return 4;
    }
    /* Clock regression must not extend or break monotonic expiry */
    if (kira_fv_tick_leases(&fv, 9000ULL) != 0 || !fv.secure_vault_active) {
        return 5;
    }
    /* Just before expiry: still active */
    if (kira_fv_tick_leases(&fv, 11019ULL) != 0 || !fv.secure_vault_active ||
        fv.expired_grabs != 0ULL) {
        return 6;
    }
    /* At expiry: auto-releases grab, increments expired_grabs, restores focus to 60 */
    if (kira_fv_tick_leases(&fv, 11020ULL) != 1 || fv.secure_vault_active ||
        fv.expired_grabs != 1ULL || fv.focused_surface_id != 60U) {
        return 7;
    }
    /* Subsequent tick is a no-op */
    if (kira_fv_tick_leases(&fv, 12000ULL) != 0 || fv.expired_grabs != 1ULL) {
        return 8;
    }
    return 0;
}

int main(void) {
    if (kira_focus_vault_selftest() != 0) {
        fprintf(stderr, "test_focus_vault: selftest failed\n");
        return 1;
    }
    if (test_normal_focus_switch() != 0) {
        fprintf(stderr, "test_focus_vault: normal focus switch failed\n");
        return 2;
    }
    if (test_secure_vault_focus_steal_denial() != 0) {
        fprintf(stderr, "test_focus_vault: secure vault focus steal denial failed\n");
        return 3;
    }
    if (test_keystroke_routing_isolation() != 0) {
        fprintf(stderr, "test_focus_vault: keystroke routing isolation failed\n");
        return 4;
    }
    if (test_grab_lease_timeout_autorelease() != 0) {
        fprintf(stderr, "test_focus_vault: grab lease timeout autorelease failed\n");
        return 5;
    }
    printf("test_focus_vault: PASS (focus switch + vault isolation + IME block + lease expiry + selftest)\n");
    return 0;
}
