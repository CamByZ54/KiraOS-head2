#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <limits.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "kira_cgroup.h"
#include "kira_dhcp.h"
#include "kira_fhr_ring.h"
#include "kira_fw.h"
#include "kira_gamepad.h"
#include "kira_gprof.h"
#include "kira_haptics.h"
#include "kira_hid.h"
#include "kira_horizon_dns.h"
#include "kira_hud.h"
#include "kira_perm.h"
#include "kira_prof.h"
#include "kira_shot.h"
#include "kira_sockmon.h"
#include "kira_uad.h"
#include "kira_vpn.h"

#ifndef KIRA_HAPTICS_H
#error "KIRA_HAPTICS_H header guard must be defined"
#endif

static int g_tests_run = 0;
static int g_tests_failed = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        g_tests_run++;                                                         \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));  \
            g_tests_failed++;                                                  \
        }                                                                      \
    } while (0)

static uint64_t g_rng_state = 0x9E3779B97F4A7C15ULL;

static uint32_t rng_next(void) {
    uint64_t x = g_rng_state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng_state = x;
    return (uint32_t)((x * 0x2545F4914F6CDD1DULL) >> 32);
}

static void fill_random_bytes(uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        buf[i] = (uint8_t)(rng_next() & 0xFFU);
    }
}

static void test_cgroup_adversarial(void) {
    kira_quota_spec_t spec;
    CHECK(kira_cgroup_get_profile(PROFILE_SANDBOX_APP, &spec) == 0,
          "cgroup profile lookup succeeds");
    CHECK(kira_cgroup_create_group("/tmp", "../escape", &spec) == -1,
          "cgroup rejects .. traversal");
    CHECK(kira_cgroup_create_group("/tmp", "a/b", &spec) == -1,
          "cgroup rejects slash in group name");
    CHECK(kira_cgroup_create_group("/tmp", ".hidden", &spec) == -1,
          "cgroup rejects leading dot group name");
    CHECK(kira_cgroup_attach_pid("/tmp", "../escape", 1234) == -1,
          "cgroup attach_pid rejects traversal");
    CHECK(kira_cgroup_attach_pid("/tmp", "valid_grp", -1) == -1,
          "cgroup attach_pid rejects negative pid");
    CHECK(kira_cgroup_freeze(-1, true, 10U) == -EINVAL,
          "cgroup freeze rejects negative dirfd");
    CHECK(kira_cgroup_kill(-1) == -1,
          "cgroup kill rejects negative dirfd");
    CHECK(kira_cgroup_reclaim(-1, 4096ULL) == -1,
          "cgroup reclaim rejects negative dirfd");
    CHECK(kira_cgroup_parse_controllers(NULL) == KIRA_CGROUP_CTRL_NONE,
          "cgroup parse_controllers handles NULL");
    CHECK(kira_cgroup_verify_rlimits(NULL, NULL) == -1,
          "cgroup verify_rlimits rejects NULL");
}

static void test_fw_adversarial(void) {
    kira_fw_engine_t *eng = (kira_fw_engine_t *)calloc(1, sizeof(*eng));
    CHECK(eng != NULL, "alloc kira_fw_engine_t");
    if (!eng) {
        return;
    }
    CHECK(kira_fw_engine_init(eng) == 0, "fw engine init succeeds");
    CHECK(kira_fw_register_app(eng, "com.example.app", KIRA_FW_ACTION_DENY) == 0,
          "fw register_app succeeds");

    kira_fw_rule_spec_t rspec;
    memset(&rspec, 0, sizeof(rspec));
    rspec.direction = KIRA_FW_DIR_OUT;
    rspec.proto = KIRA_FW_PROTO_TCP;
    rspec.port_min = 443;
    rspec.port_max = 443;
    rspec.action = KIRA_FW_ACTION_ALLOW;
    CHECK(kira_fw_parse_cidr("0.0.0.0/0", &rspec.cidr) == 0, "fw parse_cidr");
    uint32_t rule_id = 0U;
    CHECK(kira_fw_add_rule(eng, "com.example.app", &rspec, &rule_id) == 0,
          "fw add_rule succeeds");

    /* Corrupt internal counts beyond bounds to verify clamping */
    eng->global_rule_count = 999999U;
    eng->log_count = 999999U;
    for (size_t i = 0; i < KIRA_FW_MAX_APPS; i++) {
        if (eng->apps[i].in_use) {
            eng->apps[i].rule_count = 999999U;
        }
    }

    kira_fw_packet_t pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.app_id = "com.example.app";
    pkt.direction = KIRA_FW_DIR_OUT;
    pkt.proto = KIRA_FW_PROTO_TCP;
    pkt.remote_ip = 0x08080808U;
    pkt.remote_port = 443U;
    pkt.payload_bytes = 64U;

    kira_fw_verdict_t verdict;
    CHECK(kira_fw_evaluate(eng, &pkt, &verdict) == 0,
          "fw evaluate clamps corrupted rule_count");
    kira_fw_reset_counters(eng);

    kira_fw_log_entry_t lentry;
    CHECK(kira_fw_log_get(eng, KIRA_FW_LOG_CAP + 5U, &lentry) == -1,
          "fw log_get rejects out-of-bounds index despite corrupted log_count");

    free(eng);
}

static void test_perm_adversarial(void) {
    kira_perm_broker_t *broker = (kira_perm_broker_t *)calloc(1, sizeof(*broker));
    CHECK(broker != NULL, "alloc kira_perm_broker_t");
    if (!broker) {
        return;
    }
    CHECK(kira_perm_broker_init(broker) == KIRA_PERM_OK, "perm broker init succeeds");
    CHECK(kira_perm_register_app(broker, "com.kiraos.test", 1000U, 1000ULL) == KIRA_PERM_OK,
          "perm register_app succeeds");

    /* Corrupt audit head/count to verify audit_append clamps safely */
    broker->audit.head = 999999U;
    broker->audit.count = 999999U;

    kira_perm_decision_t dec;
    kira_perm_err_t rc = kira_perm_request(broker, "com.kiraos.test",
                                           KIRA_PERM_CAMERA, 1000ULL, &dec);
    CHECK(rc == KIRA_PERM_OK, "perm request handles corrupted audit ring safely");
    CHECK(broker->audit.head < KIRA_PERM_AUDIT_CAPACITY,
          "perm audit head normalized after append");
    CHECK(broker->audit.count <= KIRA_PERM_AUDIT_CAPACITY,
          "perm audit count clamped");

    free(broker);
}

static void test_sockmon_adversarial(void) {
    kira_sockmon_snapshot_t *snap =
        (kira_sockmon_snapshot_t *)calloc(1, sizeof(*snap));
    CHECK(snap != NULL, "alloc kira_sockmon_snapshot_t");
    if (!snap) {
        return;
    }

    snap->count = 999999U;
    memset(snap->sockets[0].local_ip, 'A', sizeof(snap->sockets[0].local_ip));
    memset(snap->sockets[0].remote_ip, 'B', sizeof(snap->sockets[0].remote_ip));
    snap->sockets[0].proto = KIRA_SOCK_PROTO_TCP;
    snap->sockets[0].local_port = 8080U;
    snap->sockets[0].state = KIRA_SOCK_STATE_LISTEN;

    CHECK(kira_sockmon_count_state(snap, KIRA_SOCK_PROTO_TCP, KIRA_SOCK_STATE_LISTEN) >= 1U,
          "sockmon count_state clamps corrupted count");
    CHECK(kira_sockmon_find_port(snap, KIRA_SOCK_PROTO_TCP, 8080U) != NULL,
          "sockmon find_port clamps corrupted count");
    kira_sockmon_sort(snap);

    char *table = (char *)malloc(65536U);
    CHECK(table != NULL, "alloc sockmon table buffer");
    if (table) {
        int n = kira_sockmon_format_table_filtered(snap, KIRA_SOCK_PROTO_ALL, false,
                                                   table, 65536U);
        CHECK(n > 0 || n == -1, "sockmon format_table_filtered bounded on corrupted count");
        free(table);
    }

    for (int i = 0; i < 200; i++) {
        size_t len = (size_t)(rng_next() % 160U) + 1U;
        char *line = (char *)malloc(len + 1U);
        if (!line) {
            break;
        }
        fill_random_bytes((uint8_t *)line, len);
        for (size_t j = 0; j < len; j++) {
            if (line[j] == '\0') {
                line[j] = ' ';
            }
        }
        line[len] = '\0';
        kira_sock_entry_t entry;
        (void)kira_sockmon_parse_line(line, KIRA_SOCK_PROTO_TCP, &entry);
        free(line);
    }

    free(snap);
}

static void test_vpn_adversarial(void) {
    kira_vpn_manager_t *mgr = (kira_vpn_manager_t *)calloc(1, sizeof(*mgr));
    CHECK(mgr != NULL, "alloc kira_vpn_manager_t");
    if (!mgr) {
        return;
    }
    CHECK(kira_vpn_manager_init(mgr) == KIRA_VPN_OK, "vpn manager init");
    mgr->config_loaded = true;
    mgr->config.peer_count = 999999U;
    mgr->config.iface.dns_count = 999999U;
    kira_vpn_killswitch_policy_t ks = kira_vpn_default_killswitch_policy(KIRA_VPN_KS_STRICT);
    CHECK(kira_vpn_manager_set_killswitch(mgr, &ks) == KIRA_VPN_OK, "vpn set_killswitch");

    kira_vpn_packet_t pkt = {
        .dst_ip = "8.8.8.8",
        .dst_port = 53U,
        .proto = KIRA_VPN_PROTO_UDP,
        .via_tunnel = false,
    };
    kira_vpn_decision_t dec = kira_vpn_manager_eval_egress(mgr, &pkt);
    CHECK(dec.action == KIRA_VPN_ACTION_BLOCK,
          "vpn eval_egress clamps corrupted peer_count/dns_count and blocks");

    kira_vpn_config_t *cfg = (kira_vpn_config_t *)malloc(sizeof(*cfg));
    if (cfg) {
        for (int i = 0; i < 200; i++) {
            size_t len = (size_t)(rng_next() % 256U) + 1U;
            char *buf = (char *)malloc(len + 1U);
            if (!buf) {
                break;
            }
            fill_random_bytes((uint8_t *)buf, len);
            for (size_t j = 0; j < len; j++) {
                if (buf[j] == '\0') {
                    buf[j] = '\n';
                }
            }
            buf[len] = '\0';
            (void)kira_vpn_parse_config(buf, cfg);
            kira_vpn_cidr_t cidr;
            (void)kira_vpn_parse_cidr(buf, false, &cidr);
            free(buf);
        }
        free(cfg);
    }

    CHECK(kira_w47_netext_vpn_selftest() == 0, "vpn netext selftest passes");
    free(mgr);
}

static void test_horizon_dns_adversarial(void) {
    kira_horizon_table_t *tbl = (kira_horizon_table_t *)calloc(1, sizeof(*tbl));
    kira_horizon_cache_t *cache = (kira_horizon_cache_t *)calloc(1, sizeof(*cache));
    CHECK(tbl != NULL && cache != NULL, "alloc horizon dns structs");
    if (!tbl || !cache) {
        free(tbl);
        free(cache);
        return;
    }

    kira_egress_lease_t lease;
    tbl->hdr.magic = 0xDEADBEEFU;
    tbl->hdr.version = KIRA_HORIZON_VERSION;
    CHECK(kira_horizon_resolve(tbl, cache, "example.com", 0x08080808U, 60U,
                               1000ULL, false, &lease) == -EINVAL,
          "horizon_resolve rejects bad magic");

    tbl->hdr.magic = KIRA_HORIZON_MAGIC;
    tbl->hdr.version = KIRA_HORIZON_VERSION + 1U;
    CHECK(kira_horizon_resolve(tbl, cache, "example.com", 0x08080808U, 60U,
                               1000ULL, false, &lease) == -EINVAL,
          "horizon_resolve rejects bad version");

    tbl->hdr.version = KIRA_HORIZON_VERSION;
    CHECK(kira_horizon_resolve(tbl, cache, "example.com", 0x08080808U, 300U,
                               UINT64_MAX - 10ULL, false, &lease) == 0,
          "horizon_resolve saturates expires_ns without overflow");
    CHECK(lease.lease_expires_ns == UINT64_MAX,
          "horizon_resolve saturated expires_ns == UINT64_MAX");

    cache->count = KIRA_HORIZON_CACHE_SLOTS + 1U;
    CHECK(kira_horizon_resolve(tbl, cache, "example.com", 0x08080808U, 60U,
                               1000ULL, false, &lease) == -EINVAL,
          "horizon_resolve rejects corrupted cache->count");

    CHECK(kira_horizon_selftest() == 0, "horizon_dns selftest passes");
    free(tbl);
    free(cache);
}

static void test_fhr_ring_adversarial(void) {
    int fd = -1;
    kira_fhr_shm_t *shm = NULL;
    CHECK(kira_fhr_ring_create(&fd, &shm) == 0, "fhr_ring_create succeeds");
    if (shm) {
        shm->version = KIRA_FHR_VERSION + 1U;
        kira_fhr_input_ev_t ev = { .kind = KIRA_EV_KEY, .code = 1U, .value = 1 };
        kira_fhr_input_ev_t out;
        kira_fhr_haptic_ev_t hap = { .left_motor = 100U, .mono_ns = 1000000ULL };
        CHECK(kira_fhr_ring_push_input(shm, &ev) == -EINVAL,
              "fhr_ring_push_input rejects bad version");
        CHECK(kira_fhr_ring_pop_input(shm, &out) == -EINVAL,
              "fhr_ring_pop_input rejects bad version");
        CHECK(kira_fhr_ring_emit_focus_neutral(shm, 2000000ULL) == -EINVAL,
              "fhr_ring_emit_focus_neutral rejects bad version");
        CHECK(kira_fhr_ring_push_haptic(shm, &hap) == -EINVAL,
              "fhr_ring_push_haptic rejects bad version");
        kira_fhr_ring_destroy(fd, shm);
    }
    CHECK(kira_fhr_selftest() == 0, "fhr_ring selftest passes");
}

static void test_uad_and_shot_adversarial(void) {
    CHECK(kira_uad_w32_selftest() == 0, "uad selftest passes");
    CHECK(kira_shot_w32_selftest() == 0, "shot selftest passes");

    /* Verify NO 4 MiB cap on kira_shot_inspect_buf */
    size_t big_len = (5U * 1024U * 1024U) + 17U;
    uint8_t *big_buf = (uint8_t *)calloc(1, big_len);
    CHECK(big_buf != NULL, "alloc > 5 MiB buffer for kira_shot");
    if (big_buf) {
        big_buf[0] = 0x7FU;
        big_buf[1] = 'E';
        big_buf[2] = 'L';
        big_buf[3] = 'F';
        big_buf[5] = 1U;
        big_buf[18] = 62U;
        kira_shot_card_t card;
        int rc = kira_shot_inspect_buf(big_buf, big_len, "large.bin", &card);
        CHECK(rc == 0 && card.file_size == (uint64_t)big_len,
              "kira_shot_inspect_buf accepts > 4 MiB buffers without -EFBIG");
        free(big_buf);
    }

    for (int i = 0; i < 300; i++) {
        size_t len = (size_t)(rng_next() % 256U) + 1U;
        uint8_t *buf = (uint8_t *)malloc(len);
        if (!buf) {
            break;
        }
        fill_random_bytes(buf, len);
        if (i % 3 == 0 && len >= 2) {
            buf[0] = 'P';
            buf[1] = 'K';
        } else if (i % 3 == 1 && len >= 2) {
            buf[0] = 'M';
            buf[1] = 'Z';
        } else if (len >= 4) {
            buf[0] = 0x7FU;
            buf[1] = 'E';
            buf[2] = 'L';
            buf[3] = 'F';
        }
        kira_shot_card_t card;
        (void)kira_shot_inspect_buf(buf, len, "../../evil.pdf", &card);
        (void)kira_uad_classify_buf(buf, len, "../../evil.apk");
        free(buf);
    }
}

static void test_gamepad_adversarial(void) {
    kira_gp_ctx_t *ctx = (kira_gp_ctx_t *)calloc(1, sizeof(*ctx));
    CHECK(ctx != NULL, "alloc kira_gp_ctx_t");
    if (!ctx) {
        return;
    }
    CHECK(kira_gp_init(ctx, KIRA_GP_PROFILE_XBOX) == 0, "gamepad init succeeds");

    kira_gp_stick_config_t sc = {
        .inner_deadzone = 0.15f,
        .outer_threshold = 0.95f,
        .response_curve = KIRA_GP_CURVE_LINEAR,
        .invert_x = false,
        .invert_y = false,
    };
    kira_gp_stick_t st_nan = kira_gp_process_stick(NAN, NAN, &sc);
    CHECK(st_nan.x == 0.0f && st_nan.y == 0.0f, "gamepad sanitizes NaN stick axes");
    kira_gp_stick_t st_inf = kira_gp_process_stick(INFINITY, -INFINITY, &sc);
    CHECK(isfinite(st_inf.x) && isfinite(st_inf.y) &&
          st_inf.x >= -1.0f && st_inf.x <= 1.0f &&
          st_inf.y >= -1.0f && st_inf.y <= 1.0f,
          "gamepad clamps Inf stick axes to finite [-1, 1]");
    CHECK(kira_gp_feed_evdev(ctx, 3U, 0U, INT32_MIN, 1000ULL) == 0,
          "gamepad handles INT32_MIN evdev axis");
    CHECK(kira_gp_remap_button(ctx, (kira_gp_button_t)999, KIRA_GP_BTN_SOUTH) < 0,
          "gamepad rejects out-of-range button remap");
    free(ctx);
}

static void test_hid_adversarial(void) {
    kira_hid_cursor_t cur = { .buf = NULL, .len = 16U, .pos = 0U };
    kira_hid_item_t item;
    CHECK(kira_hid_next_item(&cur, &item) == KIRA_HID_ERR_INVALID_ARG,
          "hid_next_item rejects NULL buf with non-zero len");

    kira_hid_descriptor_t *desc =
        (kira_hid_descriptor_t *)calloc(1, sizeof(*desc));
    CHECK(desc != NULL, "alloc kira_hid_descriptor_t");
    if (desc) {
        desc->report_count = 999999U;
        CHECK(kira_hid_find_report(desc, 42U) == NULL,
              "hid_find_report clamps corrupted report_count");

        static const uint8_t ovf_desc[] = {
            0x75, 0x20,                   /* Report Size (32) */
            0x97, 0xFF, 0xFF, 0xFF, 0x0F, /* Report Count (0x0FFFFFFF) */
            0x81, 0x02                    /* Input */
        };
        CHECK(kira_hid_parse(ovf_desc, sizeof(ovf_desc), desc) == KIRA_HID_ERR_OVERFLOW,
              "hid_parse detects field bit overflow");

        for (int i = 0; i < 300; i++) {
            size_t len = (size_t)(rng_next() % 128U) + 1U;
            uint8_t *buf = (uint8_t *)malloc(len);
            if (!buf) {
                break;
            }
            fill_random_bytes(buf, len);
            (void)kira_hid_parse(buf, len, desc);
            free(buf);
        }
        free(desc);
    }
}

static void test_hud_adversarial(void) {
    kira_hud_t *hud = (kira_hud_t *)calloc(1, sizeof(*hud));
    CHECK(hud != NULL, "alloc kira_hud_t");
    if (!hud) {
        return;
    }
    CHECK(kira_hud_init(hud, NULL) == KIRA_HUD_OK, "hud init succeeds");
    hud->head = 999999U;
    hud->count = 999999U;
    CHECK(kira_hud_push_frame_us(hud, 16667U) == KIRA_HUD_OK,
          "hud push_frame_us clamps corrupted head/count");
    CHECK(hud->head < KIRA_HUD_RING_CAPACITY && hud->count <= KIRA_HUD_RING_CAPACITY,
          "hud head/count restored within capacity");

    kira_hud_config_t cfg = kira_hud_default_config();
    memset(cfg.tag, 'X', sizeof(cfg.tag)); /* unterminated */
    kira_hud_metrics_t m;
    memset(&m, 0, sizeof(m));
    m.fps = NAN;
    char line[256];
    CHECK(kira_hud_format_metrics(&m, &cfg, NULL, line, sizeof(line)) == KIRA_HUD_OK,
          "hud format_metrics handles unterminated tag and NaN fps");

    free(hud);
}

static void test_haptics_prof_gprof_dhcp_adversarial(void) {
    /* Haptics */
    kira_haptics_engine_t *hap =
        (kira_haptics_engine_t *)calloc(1, sizeof(*hap));
    if (hap) {
        CHECK(kira_haptics_init(hap) == 0, "haptics init succeeds");
        kira_haptics_handle_t h = 0U;
        CHECK(kira_haptics_play_preset(hap, KIRA_HAPTICS_PRESET_UI_CLICK, 32768U, &h) == 0,
              "haptics play_preset succeeds");
        kira_haptics_output_t out_m;
        CHECK(kira_haptics_step(hap, 10U, &out_m) == 0, "haptics step succeeds");
        free(hap);
    }

    /* Prof */
    kira_prof_t *prof = (kira_prof_t *)calloc(1, sizeof(*prof));
    if (prof) {
        CHECK(kira_prof_init(prof) == 0, "prof init succeeds");
        CHECK(kira_prof_record_us(prof, "test_span", 1000ULL) == 0,
              "prof record_us succeeds");
        char tiny[4];
        CHECK(kira_prof_format_report(prof, tiny, sizeof(tiny)) < 0,
              "prof format_report rejects tiny buffer");
        free(prof);
    }

    /* Gprof */
    kira_gprof_store_t *store =
        (kira_gprof_store_t *)calloc(1, sizeof(*store));
    if (store) {
        kira_gprof_init(store);
        char base[16];
        CHECK(kira_gprof_extract_basename("/opt/games/../../evil.exe", base, sizeof(base)) == 0,
              "gprof extract_basename succeeds");
        CHECK(strcmp(base, "evil.exe") == 0, "gprof extract_basename strips path");
        kira_gprof_match_result_t mres;
        CHECK(kira_gprof_match(store, 0U, "/opt/games/evil.exe", &mres) == 0,
              "gprof match falls back to default profile");
        free(store);
    }

    /* DHCP */
    for (int i = 0; i < 300; i++) {
        size_t len = (size_t)(rng_next() % 512U) + 1U;
        uint8_t *pkt = (uint8_t *)malloc(len);
        if (!pkt) {
            break;
        }
        fill_random_bytes(pkt, len);
        if (i % 2 == 0 && len >= 240U) {
            pkt[236] = 0x63U;
            pkt[237] = 0x82U;
            pkt[238] = 0x53U;
            pkt[239] = 0x63U;
        }
        kira_dhcp_reply_t reply;
        (void)kira_dhcp_parse_reply(pkt, len, 0U, NULL, &reply);
        free(pkt);
    }
}

int main(void) {
    test_cgroup_adversarial();
    test_fw_adversarial();
    test_perm_adversarial();
    test_sockmon_adversarial();
    test_vpn_adversarial();
    test_horizon_dns_adversarial();
    test_fhr_ring_adversarial();
    test_uad_and_shot_adversarial();
    test_gamepad_adversarial();
    test_hid_adversarial();
    test_hud_adversarial();
    test_haptics_prof_gprof_dhcp_adversarial();

    if (g_tests_failed != 0) {
        fprintf(stderr, "test_adversarial_core_sys: %d/%d FAILED\n",
                g_tests_failed, g_tests_run);
        return EXIT_FAILURE;
    }

    printf("test_adversarial_core_sys: ALL PASSED (%d/%d assertions)\n",
           g_tests_run, g_tests_run);
    return EXIT_SUCCESS;
}
