#include "kira_ios_ext_host.h"

#include <stddef.h>
#include <string.h>

/* Bounded ISO C11 string length helper (avoids POSIX-only strnlen). */
static size_t kira_ext_bounded_strlen(const char *s, size_t max_len)
{
    size_t n = 0u;

    while (n < max_len && s[n] != '\0') {
        n++;
    }
    return n;
}

static void kira_ext_terminate_slot(kira_ios_ext_host_t *host,
                                    kira_ios_ext_slot_t *slot)
{
    slot->gen++;
    slot->ent_mask = 0u;
    slot->mem_cap_mib = 0u;
    slot->state = KIRA_EXT_STATE_DEAD;
    memset(slot->bundle_id, 0, sizeof(slot->bundle_id));
    if (host->active_count > 0u) {
        host->active_count--;
    }
}

int kira_ios_ext_host_init(kira_ios_ext_host_t *host)
{
    if (host == NULL) {
        return KIRA_EXT_ERR_INVAL;
    }

    memset(host, 0, sizeof(*host));
    host->default_timeout_ms = KIRA_EXT_DEFAULT_TIMEOUT_MS;
    host->initialized = 1u;
    return KIRA_EXT_OK;
}

int kira_ios_ext_host_spawn(kira_ios_ext_host_t *host,
                            const char *bundle_id,
                            uint32_t ent_mask,
                            uint32_t mem_cap_mib,
                            uint64_t now_ms,
                            uint32_t *out_slot)
{
    size_t id_len;
    uint32_t i;

    if (host == NULL || host->initialized == 0u ||
        bundle_id == NULL || out_slot == NULL) {
        return KIRA_EXT_ERR_INVAL;
    }

    if (mem_cap_mib == 0u || mem_cap_mib > KIRA_EXT_MEM_CAP_MIB) {
        return KIRA_EXT_ERR_NOMEM;
    }

    if ((ent_mask & ~KIRA_EXT_ENT_ALLOWED_MASK) != 0u) {
        return KIRA_EXT_ERR_PERM;
    }

    id_len = kira_ext_bounded_strlen(bundle_id, KIRA_EXT_BUNDLE_ID_MAX);
    if (id_len == 0u || id_len >= KIRA_EXT_BUNDLE_ID_MAX) {
        return KIRA_EXT_ERR_INVAL;
    }

    for (i = 0u; i < KIRA_EXT_MAX_SLOTS; i++) {
        kira_ios_ext_slot_t *slot = &host->slots[i];

        if (slot->state != KIRA_EXT_STATE_ALIVE) {
            if (slot->gen == 0u) {
                slot->gen = 1u;
            }
            memset(slot->bundle_id, 0, sizeof(slot->bundle_id));
            memcpy(slot->bundle_id, bundle_id, id_len);
            slot->bundle_id[id_len] = '\0';
            slot->ent_mask = ent_mask;
            slot->mem_cap_mib = mem_cap_mib;
            slot->spawn_ms = now_ms;
            slot->timeout_ms = (host->default_timeout_ms > 0ULL)
                                   ? host->default_timeout_ms
                                   : KIRA_EXT_DEFAULT_TIMEOUT_MS;
            slot->state = KIRA_EXT_STATE_ALIVE;
            host->active_count++;
            host->total_spawned++;
            *out_slot = i;
            return KIRA_EXT_OK;
        }
    }

    return KIRA_EXT_ERR_NOSPC;
}

int kira_ios_ext_host_tick_watchdog(kira_ios_ext_host_t *host,
                                    uint64_t now_ms,
                                    uint32_t *out_killed)
{
    uint32_t killed = 0u;
    uint32_t i;

    if (host == NULL || host->initialized == 0u) {
        return KIRA_EXT_ERR_INVAL;
    }

    for (i = 0u; i < KIRA_EXT_MAX_SLOTS; i++) {
        kira_ios_ext_slot_t *slot = &host->slots[i];

        if (slot->state != KIRA_EXT_STATE_ALIVE) {
            continue;
        }

        if (now_ms >= slot->spawn_ms &&
            (now_ms - slot->spawn_ms) > slot->timeout_ms) {
            kira_ext_terminate_slot(host, slot);
            host->total_killed++;
            killed++;
        }
    }

    if (out_killed != NULL) {
        *out_killed = killed;
    }
    return KIRA_EXT_OK;
}

int kira_ios_ext_host_revoke(kira_ios_ext_host_t *host, uint32_t slot)
{
    kira_ios_ext_slot_t *s;

    if (host == NULL || host->initialized == 0u ||
        slot >= KIRA_EXT_MAX_SLOTS) {
        return KIRA_EXT_ERR_INVAL;
    }

    s = &host->slots[slot];
    if (s->state != KIRA_EXT_STATE_ALIVE) {
        return KIRA_EXT_ERR_NOENT;
    }

    kira_ext_terminate_slot(host, s);
    host->total_revoked++;
    return KIRA_EXT_OK;
}

int kira_ios_ext_host_selftest(void)
{
    kira_ios_ext_host_t host;
    uint32_t slot0 = 0u;
    uint32_t slot1 = 0u;
    uint32_t killed = 0u;
    uint32_t gen_before = 0u;
    char long_id[KIRA_EXT_BUNDLE_ID_MAX + 1u];

    if (kira_ios_ext_host_init(NULL) == KIRA_EXT_OK) {
        return -1;
    }
    if (kira_ios_ext_host_init(&host) != KIRA_EXT_OK) {
        return -2;
    }

    /* 1. Valid spawn */
    if (kira_ios_ext_host_spawn(&host,
                                "com.kira.ext.weather",
                                KIRA_EXT_ENT_WIDGET |
                                    KIRA_EXT_ENT_NET_NONE |
                                    KIRA_EXT_ENT_READONLY_FS,
                                24u,
                                1000ULL,
                                &slot0) != KIRA_EXT_OK) {
        return -3;
    }
    if (slot0 >= KIRA_EXT_MAX_SLOTS || host.active_count != 1u) {
        return -4;
    }

    /* 2. Over-cap and zero-cap rejection */
    if (kira_ios_ext_host_spawn(&host,
                                "com.kira.ext.overcap",
                                KIRA_EXT_ENT_WIDGET,
                                KIRA_EXT_MEM_CAP_MIB + 1u,
                                1000ULL,
                                &slot1) == KIRA_EXT_OK) {
        return -5;
    }
    if (kira_ios_ext_host_spawn(&host,
                                "com.kira.ext.zerocap",
                                KIRA_EXT_ENT_WIDGET,
                                0u,
                                1000ULL,
                                &slot1) == KIRA_EXT_OK) {
        return -6;
    }

    /* 3. Invalid entitlement bitmask rejection */
    if (kira_ios_ext_host_spawn(&host,
                                "com.kira.ext.badent",
                                KIRA_EXT_ENT_WIDGET | (1u << 31),
                                16u,
                                1000ULL,
                                &slot1) == KIRA_EXT_OK) {
        return -7;
    }

    /* 4. Empty and too-long bundle_id rejection */
    if (kira_ios_ext_host_spawn(&host,
                                "",
                                KIRA_EXT_ENT_SHARE,
                                8u,
                                1000ULL,
                                &slot1) == KIRA_EXT_OK) {
        return -8;
    }
    memset(long_id, 'a', KIRA_EXT_BUNDLE_ID_MAX);
    long_id[KIRA_EXT_BUNDLE_ID_MAX] = '\0';
    if (kira_ios_ext_host_spawn(&host,
                                long_id,
                                KIRA_EXT_ENT_SHARE,
                                8u,
                                1000ULL,
                                &slot1) == KIRA_EXT_OK) {
        return -9;
    }

    /* 5. Watchdog expiry (boundary + exceeded) */
    if (kira_ios_ext_host_tick_watchdog(&host,
                                        1000ULL + host.default_timeout_ms,
                                        &killed) != KIRA_EXT_OK ||
        killed != 0u ||
        host.slots[slot0].state != KIRA_EXT_STATE_ALIVE) {
        return -10;
    }
    if (kira_ios_ext_host_tick_watchdog(&host,
                                        1000ULL + host.default_timeout_ms + 1ULL,
                                        &killed) != KIRA_EXT_OK ||
        killed != 1u ||
        host.active_count != 0u ||
        host.slots[slot0].state != KIRA_EXT_STATE_DEAD ||
        host.slots[slot0].ent_mask != 0u) {
        return -11;
    }

    /* 6. Revoke + double-revoke */
    if (kira_ios_ext_host_spawn(&host,
                                "com.kira.ext.autofill",
                                KIRA_EXT_ENT_AUTOFILL | KIRA_EXT_ENT_NET_NONE,
                                16u,
                                10000ULL,
                                &slot1) != KIRA_EXT_OK) {
        return -12;
    }
    gen_before = host.slots[slot1].gen;
    if (kira_ios_ext_host_revoke(&host, slot1) != KIRA_EXT_OK) {
        return -13;
    }
    if (host.slots[slot1].gen != gen_before + 1u ||
        host.slots[slot1].ent_mask != 0u ||
        host.slots[slot1].state != KIRA_EXT_STATE_DEAD ||
        host.active_count != 0u) {
        return -14;
    }
    if (kira_ios_ext_host_revoke(&host, slot1) == KIRA_EXT_OK ||
        host.slots[slot1].gen != gen_before + 1u) {
        return -15;
    }
    if (kira_ios_ext_host_revoke(&host, KIRA_EXT_MAX_SLOTS) == KIRA_EXT_OK) {
        return -16;
    }

    return KIRA_EXT_OK;
}
