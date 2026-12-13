/*
 * KiraOS v0.1.0-alpha — Unit Tests for KiraSpotlightActions Action Registry
 */

#include "kira_action_registry.h"

#include <stdio.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                 \
    do {                                                                 \
        if (cond) {                                                      \
            g_pass++;                                                    \
        } else {                                                         \
            g_fail++;                                                    \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__,    \
                    (msg));                                              \
        }                                                                \
    } while (0)

static void test_init_and_null_safety(void)
{
    kira_action_registry_t reg;

    kira_action_registry_init(NULL);
    memset(&reg, 0xA5, sizeof(reg));
    kira_action_registry_init(&reg);

    CHECK(reg.count == 0U, "init zeroes count");
    CHECK(reg.items[0].quick_key[0] == '\0', "init zeroes entries");
    CHECK(kira_action_find_key(NULL, "sys.lock") == NULL, "find NULL reg");
    CHECK(kira_action_find_key(&reg, NULL) == NULL, "find NULL key");
    CHECK(kira_action_find_key(&reg, "") == NULL, "find empty key");
    CHECK(kira_action_find_key(&reg, "sys.lock") == NULL, "find on empty reg");
    CHECK(kira_action_register(NULL, "sys.lock", "kira.sys.lock", "Lock Screen",
                               KIRA_PARAM_NONE, 0U) == -1,
          "register NULL reg rejected");
}

static void test_valid_registration_and_lookup(void)
{
    kira_action_registry_t reg;
    const kira_action_entry_t *e;

    kira_action_registry_init(&reg);

    CHECK(kira_action_register(&reg, "sys.lock", "kira.sys.lock",
                               "Lock Screen", KIRA_PARAM_NONE, 0U) == 0,
          "register NONE action");
    CHECK(kira_action_register(&reg, "web.search", "kira.web.query",
                               "Search Web", KIRA_PARAM_STR, 0U) == 0,
          "register STR action");
    CHECK(kira_action_register(&reg, "audio.vol", "kira.audio.set_volume",
                               "Set Volume", KIRA_PARAM_INT, 0U) == 0,
          "register INT action");
    CHECK(kira_action_register(&reg, "fs.open_1", "kira.fs.open",
                               "Open File", KIRA_PARAM_PATH, 0U) == 0,
          "register PATH action with underscore and digit");
    CHECK(kira_action_register(&reg, "pwr.mode-set", "kira.power.set_policy",
                               "Set Power Policy", KIRA_PARAM_ENUM, 0U) == 0,
          "register ENUM action with hyphen");
    CHECK(kira_action_register(&reg, "net.wifi.on", "kira.net.wifi_enable",
                               "Enable Wi-Fi", KIRA_PARAM_NONE, 0U) == 0,
          "register multi-segment namespaced key");

    CHECK(reg.count == 6U, "count matches 6 valid registrations");

    e = kira_action_find_key(&reg, "fs.open_1");
    CHECK(e != NULL, "lookup finds fs.open_1");
    if (e != NULL) {
        CHECK(strcmp(e->quick_key, "fs.open_1") == 0, "quick_key matches");
        CHECK(strcmp(e->mcp_tool, "kira.fs.open") == 0, "mcp_tool matches");
        CHECK(strcmp(e->label, "Open File") == 0, "label matches");
        CHECK(e->param_type == KIRA_PARAM_PATH, "param_type matches PATH");
        CHECK(e->requires_confirm == 0U, "requires_confirm is 0");
    }

    e = kira_action_find_key(&reg, "pwr.mode-set");
    CHECK(e != NULL && e->param_type == KIRA_PARAM_ENUM,
          "lookup finds ENUM action");

    CHECK(kira_action_find_key(&reg, "fs.missing") == NULL,
          "lookup returns NULL for unregistered key");
}

static void test_duplicate_rejection(void)
{
    kira_action_registry_t reg;
    const kira_action_entry_t *e;

    kira_action_registry_init(&reg);

    CHECK(kira_action_register(&reg, "sys.reboot", "kira.sys.reboot",
                               "Reboot System", KIRA_PARAM_NONE, 1U) == 0,
          "initial sys.reboot succeeds");
    CHECK(kira_action_register(&reg, "sys.reboot", "kira.sys.reboot_alt",
                               "Alt Reboot", KIRA_PARAM_STR, 0U) == -1,
          "duplicate sys.reboot rejected");

    CHECK(reg.count == 1U, "count remains 1 after duplicate rejection");
    e = kira_action_find_key(&reg, "sys.reboot");
    CHECK(e != NULL && strcmp(e->mcp_tool, "kira.sys.reboot") == 0 &&
          e->requires_confirm == 1U,
          "original entry preserved after duplicate rejection");
}

static void test_unnamespaced_and_malformed_keys(void)
{
    kira_action_registry_t reg;

    kira_action_registry_init(&reg);

    CHECK(kira_action_register(&reg, "reboot", "kira.sys.reboot",
                               "Reboot", KIRA_PARAM_NONE, 1U) == -1,
          "un-namespaced key without dot rejected");
    CHECK(kira_action_register(&reg, "", "kira.sys.reboot",
                               "Reboot", KIRA_PARAM_NONE, 1U) == -1,
          "empty quick_key rejected");
    CHECK(kira_action_register(&reg, NULL, "kira.sys.reboot",
                               "Reboot", KIRA_PARAM_NONE, 1U) == -1,
          "NULL quick_key rejected");
    CHECK(kira_action_register(&reg, ".reboot", "kira.sys.reboot",
                               "Reboot", KIRA_PARAM_NONE, 1U) == -1,
          "leading dot quick_key rejected");
    CHECK(kira_action_register(&reg, "sys.", "kira.sys.reboot",
                               "Reboot", KIRA_PARAM_NONE, 1U) == -1,
          "trailing dot quick_key rejected");
    CHECK(kira_action_register(&reg, "sys..reboot", "kira.sys.reboot",
                               "Reboot", KIRA_PARAM_NONE, 1U) == -1,
          "consecutive dots quick_key rejected");
    CHECK(kira_action_register(&reg, "Sys.reboot", "kira.sys.reboot",
                               "Reboot", KIRA_PARAM_NONE, 1U) == -1,
          "uppercase quick_key rejected");
    CHECK(kira_action_register(&reg, "sys.re boot", "kira.sys.reboot",
                               "Reboot", KIRA_PARAM_NONE, 1U) == -1,
          "space in quick_key rejected");
    CHECK(kira_action_register(&reg, "sys.re\nboot", "kira.sys.reboot",
                               "Reboot", KIRA_PARAM_NONE, 1U) == -1,
          "control char in quick_key rejected");
    CHECK(kira_action_register(&reg, "sys.re/boot", "kira.sys.reboot",
                               "Reboot", KIRA_PARAM_NONE, 1U) == -1,
          "slash in quick_key rejected");
    CHECK(kira_action_register(&reg, "sys.0123456789abcdef", "kira.sys.reboot",
                               "Reboot", KIRA_PARAM_NONE, 1U) == -1,
          "overlong quick_key (>15 chars) rejected");

    /* Invalid mcp_tool / label / param_type */
    CHECK(kira_action_register(&reg, "sys.ok", "", "Label",
                               KIRA_PARAM_NONE, 0U) == -1,
          "empty mcp_tool rejected");
    CHECK(kira_action_register(&reg, "sys.ok", "kira.sys\tbad", "Label",
                               KIRA_PARAM_NONE, 0U) == -1,
          "control char in mcp_tool rejected");
    CHECK(kira_action_register(&reg, "sys.ok", "kira.sys bad", "Label",
                               KIRA_PARAM_NONE, 0U) == -1,
          "space in mcp_tool rejected");
    CHECK(kira_action_register(&reg, "sys.ok", "kira.sys.ok", "",
                               KIRA_PARAM_NONE, 0U) == -1,
          "empty label rejected");
    CHECK(kira_action_register(&reg, "sys.ok", "kira.sys.ok", "   ",
                               KIRA_PARAM_NONE, 0U) == -1,
          "whitespace-only label rejected");
    CHECK(kira_action_register(&reg, "sys.ok", "kira.sys.ok", "Bad\x1bLabel",
                               KIRA_PARAM_NONE, 0U) == -1,
          "ESC control char in label rejected");
    CHECK(kira_action_register(&reg, "sys.ok", "kira.sys.ok", "Bad\x7fLabel",
                               KIRA_PARAM_NONE, 0U) == -1,
          "DEL control char in label rejected");
    CHECK(kira_action_register(&reg, "sys.ok", "kira.sys.ok", "Label",
                               (kira_action_param_t)99, 0U) == -1,
          "invalid param_type rejected");

    CHECK(reg.count == 0U, "no malformed entries were added");
}

static void test_destructive_confirm_flag(void)
{
    kira_action_registry_t reg;
    const kira_action_entry_t *safe_e;
    const kira_action_entry_t *dest_e;
    const kira_action_entry_t *norm_e;

    kira_action_registry_init(&reg);

    CHECK(kira_action_register(&reg, "fs.list", "kira.fs.list",
                               "List Directory", KIRA_PARAM_PATH, 0U) == 0,
          "non-destructive action registered");
    CHECK(kira_action_register(&reg, "fs.wipe", "kira.fs.wipe",
                               "Wipe Volume", KIRA_PARAM_PATH, 1U) == 0,
          "destructive action registered");
    CHECK(kira_action_register(&reg, "sys.nuke", "kira.sys.factory_reset",
                               "Factory Reset", KIRA_PARAM_NONE, 7U) == 0,
          "non-zero confirm flag accepted");

    safe_e = kira_action_find_key(&reg, "fs.list");
    dest_e = kira_action_find_key(&reg, "fs.wipe");
    norm_e = kira_action_find_key(&reg, "sys.nuke");

    CHECK(safe_e != NULL && safe_e->requires_confirm == 0U,
          "non-destructive flag is 0");
    CHECK(dest_e != NULL && dest_e->requires_confirm == 1U,
          "destructive flag is 1");
    CHECK(norm_e != NULL && norm_e->requires_confirm == 1U,
          "non-zero destructive flag normalized to 1");
}

static void test_capacity_limit(void)
{
    kira_action_registry_t reg;
    char key[16];
    char tool[48];
    char label[64];
    size_t i;

    kira_action_registry_init(&reg);

    for (i = 0U; i < KIRA_ACTION_MAX_ENTRIES; i++) {
        snprintf(key, sizeof(key), "ns.act%02u", (unsigned)i);
        snprintf(tool, sizeof(tool), "kira.ns.action_%02u", (unsigned)i);
        snprintf(label, sizeof(label), "Action %02u", (unsigned)i);
        if (kira_action_register(&reg, key, tool, label,
                                 KIRA_PARAM_NONE, 0U) != 0) {
            break;
        }
    }

    CHECK(i == KIRA_ACTION_MAX_ENTRIES && reg.count == KIRA_ACTION_MAX_ENTRIES,
          "fills exactly KIRA_ACTION_MAX_ENTRIES (64)");
    CHECK(kira_action_register(&reg, "ns.overflow", "kira.ns.overflow",
                               "Overflow", KIRA_PARAM_NONE, 0U) == -1,
          "65th registration rejected");
    CHECK(reg.count == KIRA_ACTION_MAX_ENTRIES,
          "count stays at KIRA_ACTION_MAX_ENTRIES");
    CHECK(kira_action_find_key(&reg, "ns.act63") != NULL,
          "last registered entry is retrievable");
    CHECK(kira_action_find_key(&reg, "ns.overflow") == NULL,
          "overflow entry was not stored");
}

int main(void)
{
    test_init_and_null_safety();
    test_valid_registration_and_lookup();
    test_duplicate_rejection();
    test_unnamespaced_and_malformed_keys();
    test_destructive_confirm_flag();
    test_capacity_limit();

    printf("test_action_registry: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
