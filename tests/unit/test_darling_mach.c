#include "kira_darling_mach.h"

#include <stdio.h>
#include <string.h>

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            return 1;                                                        \
        }                                                                    \
    } while (0)

static kira_dmach_err_t test_kobj_echo_handler(
    const kira_dmach_msg2_t *req,
    kira_dmach_msg2_t *reply,
    void *ctx)
{
    uint32_t *calls = (uint32_t *)ctx;
    if (calls != NULL) {
        (*calls)++;
    }
    if (reply != NULL && req != NULL) {
        memset(reply, 0, sizeof(*reply));
        reply->msgh_id = req->msgh_id + 100u;
        reply->payload_len = req->payload_len;
        if (req->payload_len > 0u && req->payload_len <= KIRA_DMACH_MAX_INLINE_DATA) {
            memcpy(reply->payload, req->payload, (size_t)req->payload_len);
        }
    }
    return KIRA_DMACH_OK;
}

static int test_selftest(void)
{
    CHECK(kira_darling_mach_selftest() == 0);
    return 0;
}

static int test_broker_lifecycle_and_null_guards(void)
{
    kira_dmach_broker_t broker;
    kira_dmach_port_t port = KIRA_DMACH_PORT_NULL;
    kira_dmach_stats_t stats;

    memset(&broker, 0, sizeof(broker));
    CHECK(kira_dmach_broker_init(NULL, KIRA_DMACH_HARDEN_ALL) == KIRA_DMACH_ERR_INVALID);
    CHECK(kira_dmach_port_alloc(&broker, 1u, KIRA_DMACH_PORT_KIND_USER,
                                KIRA_DMACH_RIGHT_SEND, 4u, &port) == KIRA_DMACH_ERR_NOT_INIT);
    CHECK(kira_dmach_get_stats(&broker, &stats) == KIRA_DMACH_ERR_NOT_INIT);

    CHECK(kira_dmach_broker_init(&broker, KIRA_DMACH_HARDEN_ALL) == KIRA_DMACH_OK);
    CHECK(kira_dmach_get_stats(&broker, &stats) == KIRA_DMACH_OK);
    CHECK(stats.msgs_sent == 0u);
    CHECK(stats.msgs_received == 0u);

    kira_dmach_broker_wipe(&broker);
    CHECK(broker.magic == 0u);
    CHECK(kira_dmach_get_stats(&broker, &stats) == KIRA_DMACH_ERR_NOT_INIT);
    return 0;
}

static int test_port_fifo_and_send_once(void)
{
    kira_dmach_broker_t broker;
    kira_dmach_port_t qport = KIRA_DMACH_PORT_NULL;
    kira_dmach_port_t once_port = KIRA_DMACH_PORT_NULL;
    kira_dmach_port_t send_only = KIRA_DMACH_PORT_NULL;
    kira_dmach_msg2_t msg;
    kira_dmach_msg2_t rx;

    CHECK(kira_dmach_broker_init(&broker, KIRA_DMACH_HARDEN_ALL) == KIRA_DMACH_OK);
    CHECK(kira_dmach_port_alloc(&broker, 10u, KIRA_DMACH_PORT_KIND_USER,
                                KIRA_DMACH_RIGHT_SEND | KIRA_DMACH_RIGHT_RECEIVE,
                                2u, &qport) == KIRA_DMACH_OK);

    /* Empty queue recv fails */
    CHECK(kira_dmach_msg2_recv(&broker, qport, &rx) == KIRA_DMACH_ERR_QUEUE_EMPTY);

    /* Enqueue 2 messages (hits queue_limit=2) */
    memset(&msg, 0, sizeof(msg));
    msg.remote_port = qport;
    msg.options = KMACH64_SEND_MSG;
    msg.msgh_id = 1001u;
    msg.payload_len = 2u;
    msg.payload[0] = 0xAAu;
    msg.payload[1] = 0x01u;
    CHECK(kira_dmach_msg2_send(&broker, &msg, NULL) == KIRA_DMACH_OK);

    msg.msgh_id = 1002u;
    msg.payload[1] = 0x02u;
    CHECK(kira_dmach_msg2_send(&broker, &msg, NULL) == KIRA_DMACH_OK);

    /* 3rd message exceeds queue_limit */
    msg.msgh_id = 1003u;
    CHECK(kira_dmach_msg2_send(&broker, &msg, NULL) == KIRA_DMACH_ERR_QUEUE_FULL);

    /* FIFO order check */
    CHECK(kira_dmach_msg2_recv(&broker, qport, &rx) == KIRA_DMACH_OK);
    CHECK(rx.msgh_id == 1001u && rx.payload[1] == 0x01u);
    CHECK(kira_dmach_msg2_recv(&broker, qport, &rx) == KIRA_DMACH_OK);
    CHECK(rx.msgh_id == 1002u && rx.payload[1] == 0x02u);
    CHECK(kira_dmach_msg2_recv(&broker, qport, &rx) == KIRA_DMACH_ERR_QUEUE_EMPTY);

    /* SEND_ONCE burns after 1st send */
    CHECK(kira_dmach_port_alloc(&broker, 10u, KIRA_DMACH_PORT_KIND_USER,
                                KIRA_DMACH_RIGHT_SEND_ONCE | KIRA_DMACH_RIGHT_RECEIVE,
                                4u, &once_port) == KIRA_DMACH_OK);
    memset(&msg, 0, sizeof(msg));
    msg.remote_port = once_port;
    msg.options = KMACH64_SEND_MSG;
    msg.msgh_id = 2001u;
    CHECK(kira_dmach_msg2_send(&broker, &msg, NULL) == KIRA_DMACH_OK);
    CHECK(kira_dmach_msg2_send(&broker, &msg, NULL) == KIRA_DMACH_ERR_NO_RIGHTS);
    CHECK(kira_dmach_msg2_recv(&broker, once_port, &rx) == KIRA_DMACH_OK);
    CHECK(rx.msgh_id == 2001u);

    /* Receive without RECEIVE right fails */
    CHECK(kira_dmach_port_alloc(&broker, 10u, KIRA_DMACH_PORT_KIND_USER,
                                KIRA_DMACH_RIGHT_SEND, 2u, &send_only) == KIRA_DMACH_OK);
    CHECK(kira_dmach_msg2_recv(&broker, send_only, &rx) == KIRA_DMACH_ERR_NO_RIGHTS);

    kira_dmach_broker_wipe(&broker);
    return 0;
}

static int test_mach_msg2_domain_separation(void)
{
    kira_dmach_broker_t broker;
    kira_dmach_port_t user_port = KIRA_DMACH_PORT_NULL;
    kira_dmach_port_t svc_port = KIRA_DMACH_PORT_NULL;
    kira_dmach_port_t kobj_port = KIRA_DMACH_PORT_NULL;
    kira_dmach_msg2_t msg;
    kira_dmach_msg2_t reply;
    kira_dmach_stats_t stats;
    uint32_t kobj_calls = 0u;

    CHECK(kira_dmach_broker_init(&broker, KIRA_DMACH_HARDEN_ALL) == KIRA_DMACH_OK);
    CHECK(kira_dmach_port_alloc(&broker, 10u, KIRA_DMACH_PORT_KIND_USER,
                                KIRA_DMACH_RIGHT_SEND | KIRA_DMACH_RIGHT_RECEIVE,
                                4u, &user_port) == KIRA_DMACH_OK);
    CHECK(kira_dmach_port_alloc(&broker, 20u, KIRA_DMACH_PORT_KIND_SERVICE,
                                KIRA_DMACH_RIGHT_SEND | KIRA_DMACH_RIGHT_RECEIVE,
                                4u, &svc_port) == KIRA_DMACH_OK);
    CHECK(kira_dmach_port_alloc_kobject(&broker, 1u, KIRA_DMACH_RIGHT_KOBJECT,
                                        test_kobj_echo_handler, &kobj_calls,
                                        &kobj_port) == KIRA_DMACH_OK);

    /* Adversarial: KMACH64_SEND_KOBJECT_CALL targeting user queue port */
    memset(&msg, 0, sizeof(msg));
    msg.msgh_id = 300u;
    msg.remote_port = user_port;
    msg.options = KMACH64_SEND_KOBJECT_CALL;
    CHECK(kira_dmach_msg2_send(&broker, &msg, &reply) == KIRA_DMACH_ERR_DOMAIN_MISMATCH);

    /* Adversarial: KMACH64_SEND_KOBJECT_CALL targeting service queue port */
    msg.remote_port = svc_port;
    CHECK(kira_dmach_msg2_send(&broker, &msg, &reply) == KIRA_DMACH_ERR_DOMAIN_MISMATCH);

    /* Adversarial: Regular KMACH64_SEND_MSG targeting kobject port */
    msg.remote_port = kobj_port;
    msg.options = KMACH64_SEND_MSG;
    CHECK(kira_dmach_msg2_send(&broker, &msg, NULL) == KIRA_DMACH_ERR_DOMAIN_MISMATCH);

    /* Adversarial: Recv on kobject port */
    CHECK(kira_dmach_msg2_recv(&broker, kobj_port, &reply) == KIRA_DMACH_ERR_DOMAIN_MISMATCH);

    /* Legitimate kobject call succeeds */
    msg.remote_port = kobj_port;
    msg.options = KMACH64_SEND_KOBJECT_CALL;
    msg.payload_len = 3u;
    msg.payload[0] = 'O';
    msg.payload[1] = 'K';
    msg.payload[2] = '!';
    CHECK(kira_dmach_msg2_send(&broker, &msg, &reply) == KIRA_DMACH_OK);
    CHECK(kobj_calls == 1u);
    CHECK(reply.msgh_id == 400u);
    CHECK(reply.payload_len == 3u && memcmp(reply.payload, "OK!", 3u) == 0);

    CHECK(kira_dmach_get_stats(&broker, &stats) == KIRA_DMACH_OK);
    CHECK(stats.rejected_domain_mismatch == 4u);
    CHECK(stats.kobj_calls_handled == 1u);

    kira_dmach_broker_wipe(&broker);
    return 0;
}

static int test_mach_msg2_kobject_aux_rejection(void)
{
    kira_dmach_broker_t broker;
    kira_dmach_port_t user_port = KIRA_DMACH_PORT_NULL;
    kira_dmach_port_t kobj_port = KIRA_DMACH_PORT_NULL;
    kira_dmach_msg2_t msg;
    kira_dmach_msg2_t rx;
    kira_dmach_stats_t stats;

    CHECK(kira_dmach_broker_init(&broker, KIRA_DMACH_HARDEN_ALL) == KIRA_DMACH_OK);
    CHECK(kira_dmach_port_alloc(&broker, 10u, KIRA_DMACH_PORT_KIND_USER,
                                KIRA_DMACH_RIGHT_SEND | KIRA_DMACH_RIGHT_RECEIVE,
                                4u, &user_port) == KIRA_DMACH_OK);
    CHECK(kira_dmach_port_alloc_kobject(&broker, 1u, KIRA_DMACH_RIGHT_KOBJECT,
                                        NULL, NULL, &kobj_port) == KIRA_DMACH_OK);

    /* Adversarial: aux_size != 0 on kobject call */
    memset(&msg, 0, sizeof(msg));
    msg.msgh_id = 500u;
    msg.remote_port = kobj_port;
    msg.options = KMACH64_SEND_KOBJECT_CALL;
    msg.aux_size = 1u;
    msg.aux_data[0] = 0x5Au;
    CHECK(kira_dmach_msg2_send(&broker, &msg, NULL) == KIRA_DMACH_ERR_KOBJ_AUX_FORBIDDEN);

    msg.aux_size = KIRA_DMACH_MAX_AUX_DATA;
    CHECK(kira_dmach_msg2_send(&broker, &msg, NULL) == KIRA_DMACH_ERR_KOBJ_AUX_FORBIDDEN);

    /* Non-kobject user IPC may carry bounded aux_data */
    memset(&msg, 0, sizeof(msg));
    msg.msgh_id = 501u;
    msg.remote_port = user_port;
    msg.options = KMACH64_SEND_MSG;
    msg.aux_size = 4u;
    msg.aux_data[0] = 0x11u;
    msg.aux_data[1] = 0x22u;
    msg.aux_data[2] = 0x33u;
    msg.aux_data[3] = 0x44u;
    CHECK(kira_dmach_msg2_send(&broker, &msg, NULL) == KIRA_DMACH_OK);
    CHECK(kira_dmach_msg2_recv(&broker, user_port, &rx) == KIRA_DMACH_OK);
    CHECK(rx.aux_size == 4u && rx.aux_data[0] == 0x11u && rx.aux_data[3] == 0x44u);

    CHECK(kira_dmach_get_stats(&broker, &stats) == KIRA_DMACH_OK);
    CHECK(stats.rejected_kobj_aux == 2u);

    kira_dmach_broker_wipe(&broker);
    return 0;
}

static int test_mach_msg2_ool_port_array_and_desc_cap(void)
{
    kira_dmach_broker_t hardened;
    kira_dmach_broker_t compat;
    kira_dmach_port_t h_port = KIRA_DMACH_PORT_NULL;
    kira_dmach_port_t c_port = KIRA_DMACH_PORT_NULL;
    kira_dmach_port_t aux_port = KIRA_DMACH_PORT_NULL;
    kira_dmach_msg2_t msg;
    kira_dmach_stats_t stats;
    uint32_t i;

    CHECK(kira_dmach_broker_init(&hardened, KIRA_DMACH_HARDEN_ALL) == KIRA_DMACH_OK);
    CHECK(kira_dmach_port_alloc(&hardened, 10u, KIRA_DMACH_PORT_KIND_USER,
                                KIRA_DMACH_RIGHT_SEND | KIRA_DMACH_RIGHT_RECEIVE,
                                4u, &h_port) == KIRA_DMACH_OK);
    CHECK(kira_dmach_port_alloc(&hardened, 10u, KIRA_DMACH_PORT_KIND_USER,
                                KIRA_DMACH_RIGHT_SEND, 4u, &aux_port) == KIRA_DMACH_OK);

    /* Adversarial: OOL_PORT_ARRAY blocked in hardened mode */
    memset(&msg, 0, sizeof(msg));
    msg.msgh_id = 600u;
    msg.remote_port = h_port;
    msg.options = KMACH64_SEND_MSG;
    msg.desc_count = 1u;
    msg.descs[0].type = KIRA_DMACH_DESC_OOL_PORT_ARRAY;
    msg.descs[0].ool_count = 4u;
    CHECK(kira_dmach_msg2_send(&hardened, &msg, NULL) == KIRA_DMACH_ERR_OOL_PORT_FORBIDDEN);

    /* Adversarial: desc_count == 17 (> 16) rejected */
    memset(&msg, 0, sizeof(msg));
    msg.msgh_id = 601u;
    msg.remote_port = h_port;
    msg.options = KMACH64_SEND_MSG;
    msg.desc_count = KIRA_DMACH_MAX_DESCS + 1u;
    CHECK(kira_dmach_msg2_send(&hardened, &msg, NULL) == KIRA_DMACH_ERR_DESC_LIMIT);

    /* Adversarial: desc_count == UINT32_MAX rejected */
    msg.desc_count = UINT32_MAX;
    CHECK(kira_dmach_msg2_send(&hardened, &msg, NULL) == KIRA_DMACH_ERR_DESC_LIMIT);

    /* Exactly 16 valid descriptors succeeds */
    msg.desc_count = KIRA_DMACH_MAX_DESCS;
    for (i = 0u; i < KIRA_DMACH_MAX_DESCS; i++) {
        if ((i & 1u) == 0u) {
            msg.descs[i].type = KIRA_DMACH_DESC_OOL_DATA;
            msg.descs[i].ool_size = 64u;
        } else {
            msg.descs[i].type = KIRA_DMACH_DESC_PORT;
            msg.descs[i].port = aux_port;
            msg.descs[i].rights = KIRA_DMACH_RIGHT_SEND;
        }
    }
    CHECK(kira_dmach_msg2_send(&hardened, &msg, NULL) == KIRA_DMACH_OK);

    /* Adversarial: PORT descriptor with destroyed/stale port fails */
    CHECK(kira_dmach_port_destroy(&hardened, aux_port) == KIRA_DMACH_OK);
    CHECK(kira_dmach_msg2_send(&hardened, &msg, NULL) == KIRA_DMACH_ERR_STALE_GEN);

    CHECK(kira_dmach_get_stats(&hardened, &stats) == KIRA_DMACH_OK);
    CHECK(stats.rejected_ool_port_array == 1u);
    CHECK(stats.rejected_desc_limit == 2u);
    CHECK(stats.rejected_stale_gen == 1u);

    /* Non-hardened mode allows bounded OOL_PORT_ARRAY but still enforces cap <= 16 */
    CHECK(kira_dmach_broker_init(&compat, 0u) == KIRA_DMACH_OK);
    CHECK(kira_dmach_port_alloc(&compat, 10u, KIRA_DMACH_PORT_KIND_USER,
                                KIRA_DMACH_RIGHT_SEND | KIRA_DMACH_RIGHT_RECEIVE,
                                4u, &c_port) == KIRA_DMACH_OK);
    memset(&msg, 0, sizeof(msg));
    msg.msgh_id = 602u;
    msg.remote_port = c_port;
    msg.options = KMACH64_SEND_MSG;
    msg.desc_count = 1u;
    msg.descs[0].type = KIRA_DMACH_DESC_OOL_PORT_ARRAY;
    msg.descs[0].ool_count = 4u;
    CHECK(kira_dmach_msg2_send(&compat, &msg, NULL) == KIRA_DMACH_OK);

    msg.descs[0].ool_count = KIRA_DMACH_MAX_DESCS + 1u;
    CHECK(kira_dmach_msg2_send(&compat, &msg, NULL) == KIRA_DMACH_ERR_DESC_LIMIT);

    kira_dmach_broker_wipe(&hardened);
    kira_dmach_broker_wipe(&compat);
    return 0;
}

static int test_port_generation_uaf_and_pool_drain(void)
{
    kira_dmach_broker_t broker;
    kira_dmach_port_t p1 = KIRA_DMACH_PORT_NULL;
    kira_dmach_port_t p2 = KIRA_DMACH_PORT_NULL;
    kira_dmach_msg2_t msg;
    kira_dmach_msg2_t rx;
    kira_dmach_port_kind_t kind = KIRA_DMACH_PORT_KIND_NONE;
    uint32_t i;

    CHECK(kira_dmach_broker_init(&broker, KIRA_DMACH_HARDEN_ALL) == KIRA_DMACH_OK);
    CHECK(kira_dmach_port_alloc(&broker, 10u, KIRA_DMACH_PORT_KIND_USER,
                                KIRA_DMACH_RIGHT_SEND | KIRA_DMACH_RIGHT_RECEIVE,
                                8u, &p1) == KIRA_DMACH_OK);

    /* Enqueue 4 messages then destroy port to verify pool draining */
    memset(&msg, 0, sizeof(msg));
    msg.remote_port = p1;
    msg.options = KMACH64_SEND_MSG;
    for (i = 0u; i < 4u; i++) {
        msg.msgh_id = 700u + i;
        CHECK(kira_dmach_msg2_send(&broker, &msg, NULL) == KIRA_DMACH_OK);
    }

    CHECK(kira_dmach_port_destroy(&broker, p1) == KIRA_DMACH_OK);

    /* Stale handle rejected immediately before slot reuse */
    CHECK(kira_dmach_port_validate(&broker, p1, &kind) == KIRA_DMACH_ERR_STALE_GEN);
    CHECK(kira_dmach_port_destroy(&broker, p1) == KIRA_DMACH_ERR_STALE_GEN);
    CHECK(kira_dmach_msg2_send(&broker, &msg, NULL) == KIRA_DMACH_ERR_STALE_GEN);
    CHECK(kira_dmach_msg2_recv(&broker, p1, &rx) == KIRA_DMACH_ERR_STALE_GEN);

    /* Reallocate same slot -> different generation */
    CHECK(kira_dmach_port_alloc(&broker, 20u, KIRA_DMACH_PORT_KIND_USER,
                                KIRA_DMACH_RIGHT_SEND | KIRA_DMACH_RIGHT_RECEIVE,
                                8u, &p2) == KIRA_DMACH_OK);
    CHECK(KIRA_DMACH_HANDLE_INDEX(p2) == KIRA_DMACH_HANDLE_INDEX(p1));
    CHECK(KIRA_DMACH_HANDLE_GEN(p2) != KIRA_DMACH_HANDLE_GEN(p1));

    /* Old p1 still rejected as stale; new p2 works cleanly */
    CHECK(kira_dmach_msg2_send(&broker, &msg, NULL) == KIRA_DMACH_ERR_STALE_GEN);
    msg.remote_port = p2;
    msg.msgh_id = 777u;
    CHECK(kira_dmach_msg2_send(&broker, &msg, NULL) == KIRA_DMACH_OK);
    CHECK(kira_dmach_msg2_recv(&broker, p2, &rx) == KIRA_DMACH_OK);
    CHECK(rx.msgh_id == 777u);

    kira_dmach_broker_wipe(&broker);
    return 0;
}

static int test_voucher_lifecycle_and_uaf(void)
{
    kira_dmach_broker_t broker;
    kira_dmach_port_t port = KIRA_DMACH_PORT_NULL;
    kira_dmach_voucher_t v1 = KIRA_DMACH_VOUCHER_NULL;
    kira_dmach_voucher_t v2 = KIRA_DMACH_VOUCHER_NULL;
    kira_dmach_voucher_info_t info;
    kira_dmach_msg2_t msg;
    const uint8_t attr[6] = { 'A', 'U', 'D', 'I', 'T', '1' };

    CHECK(kira_dmach_broker_init(&broker, KIRA_DMACH_HARDEN_ALL) == KIRA_DMACH_OK);
    CHECK(kira_dmach_port_alloc(&broker, 50u, KIRA_DMACH_PORT_KIND_USER,
                                KIRA_DMACH_RIGHT_SEND | KIRA_DMACH_RIGHT_RECEIVE,
                                4u, &port) == KIRA_DMACH_OK);
    CHECK(kira_dmach_voucher_create(&broker, 50u, 1000u, 12, attr, 6u,
                                    &v1) == KIRA_DMACH_OK);

    CHECK(kira_dmach_voucher_inspect(&broker, v1, &info) == KIRA_DMACH_OK);
    CHECK(info.owner_pid == 50u && info.owner_uid == 1000u);
    CHECK(info.importance == 12 && info.refcount == 1u && info.attr_len == 6u);
    CHECK(memcmp(info.attr, attr, 6u) == 0);

    /* Strict voucher hardening requires KMACH64_SEND_VOUCHER when voucher is attached */
    memset(&msg, 0, sizeof(msg));
    msg.remote_port = port;
    msg.voucher = v1;
    msg.options = KMACH64_SEND_MSG;
    CHECK(kira_dmach_msg2_send(&broker, &msg, NULL) == KIRA_DMACH_ERR_VOUCHER_INVALID);

    msg.options = KMACH64_SEND_MSG | KMACH64_SEND_VOUCHER;
    CHECK(kira_dmach_msg2_send(&broker, &msg, NULL) == KIRA_DMACH_OK);

    /* Retain & double release */
    CHECK(kira_dmach_voucher_retain(&broker, v1) == KIRA_DMACH_OK);
    CHECK(kira_dmach_voucher_release(&broker, v1) == KIRA_DMACH_OK);
    CHECK(kira_dmach_voucher_inspect(&broker, v1, &info) == KIRA_DMACH_OK);
    CHECK(info.refcount == 1u);

    CHECK(kira_dmach_voucher_release(&broker, v1) == KIRA_DMACH_OK);

    /* Stale voucher UAF checks */
    CHECK(kira_dmach_voucher_inspect(&broker, v1, &info) == KIRA_DMACH_ERR_STALE_GEN);
    CHECK(kira_dmach_voucher_retain(&broker, v1) == KIRA_DMACH_ERR_STALE_GEN);
    CHECK(kira_dmach_voucher_release(&broker, v1) == KIRA_DMACH_ERR_STALE_GEN);
    CHECK(kira_dmach_msg2_send(&broker, &msg, NULL) == KIRA_DMACH_ERR_STALE_GEN);

    /* Slot reuse gets fresh generation */
    CHECK(kira_dmach_voucher_create(&broker, 60u, 1001u, 1, NULL, 0u,
                                    &v2) == KIRA_DMACH_OK);
    CHECK(KIRA_DMACH_HANDLE_INDEX(v2) == KIRA_DMACH_HANDLE_INDEX(v1));
    CHECK(KIRA_DMACH_HANDLE_GEN(v2) != KIRA_DMACH_HANDLE_GEN(v1));
    CHECK(kira_dmach_voucher_inspect(&broker, v1, &info) == KIRA_DMACH_ERR_STALE_GEN);
    CHECK(kira_dmach_voucher_inspect(&broker, v2, &info) == KIRA_DMACH_OK);

    kira_dmach_broker_wipe(&broker);
    return 0;
}

static int test_xpc_bootstrap_registry(void)
{
    kira_dmach_broker_t broker;
    kira_dmach_port_t svc1 = KIRA_DMACH_PORT_NULL;
    kira_dmach_port_t svc2 = KIRA_DMACH_PORT_NULL;
    kira_dmach_port_t kobj = KIRA_DMACH_PORT_NULL;
    kira_dmach_port_t found = KIRA_DMACH_PORT_NULL;

    CHECK(kira_dmach_broker_init(&broker, KIRA_DMACH_HARDEN_ALL) == KIRA_DMACH_OK);
    CHECK(kira_dmach_port_alloc(&broker, 100u, KIRA_DMACH_PORT_KIND_SERVICE,
                                KIRA_DMACH_RIGHT_SEND | KIRA_DMACH_RIGHT_RECEIVE,
                                4u, &svc1) == KIRA_DMACH_OK);
    CHECK(kira_dmach_port_alloc(&broker, 101u, KIRA_DMACH_PORT_KIND_SERVICE,
                                KIRA_DMACH_RIGHT_SEND | KIRA_DMACH_RIGHT_RECEIVE,
                                4u, &svc2) == KIRA_DMACH_OK);
    CHECK(kira_dmach_port_alloc_kobject(&broker, 1u, KIRA_DMACH_RIGHT_KOBJECT,
                                        NULL, NULL, &kobj) == KIRA_DMACH_OK);

    /* Invalid names & kobject port rejected */
    CHECK(kira_dmach_xpc_register(&broker, "", 100u, svc1, KIRA_DMACH_UID_ANY) == KIRA_DMACH_ERR_INVALID);
    CHECK(kira_dmach_xpc_register(&broker, "bad name/slash", 100u, svc1, KIRA_DMACH_UID_ANY) == KIRA_DMACH_ERR_INVALID);
    CHECK(kira_dmach_xpc_register(&broker, "org.kiraos.kobj", 1u, kobj, KIRA_DMACH_UID_ANY) == KIRA_DMACH_ERR_DOMAIN_MISMATCH);

    /* Register + duplicate rejection */
    CHECK(kira_dmach_xpc_register(&broker, "org.kiraos.windowserver", 100u, svc1, 1000u) == KIRA_DMACH_OK);
    CHECK(kira_dmach_xpc_register(&broker, "org.kiraos.windowserver", 101u, svc2, 1000u) == KIRA_DMACH_ERR_SERVICE_EXISTS);

    /* UID ACL enforcement */
    CHECK(kira_dmach_xpc_lookup(&broker, "org.kiraos.windowserver", 2000u, &found) == KIRA_DMACH_ERR_PERMISSION);
    CHECK(kira_dmach_xpc_lookup(&broker, "org.kiraos.windowserver", 1000u, &found) == KIRA_DMACH_OK);
    CHECK(found == svc1);
    /* Root UID 0 allowed */
    found = KIRA_DMACH_PORT_NULL;
    CHECK(kira_dmach_xpc_lookup(&broker, "org.kiraos.windowserver", 0u, &found) == KIRA_DMACH_OK);
    CHECK(found == svc1);

    /* Unregister permission check */
    CHECK(kira_dmach_xpc_unregister(&broker, "org.kiraos.windowserver", 999u) == KIRA_DMACH_ERR_PERMISSION);

    /* Destroying backing port causes auto-prune on lookup */
    CHECK(kira_dmach_port_destroy(&broker, svc1) == KIRA_DMACH_OK);
    CHECK(kira_dmach_xpc_lookup(&broker, "org.kiraos.windowserver", 1000u, &found) == KIRA_DMACH_ERR_PORT_DEAD);
    CHECK(kira_dmach_xpc_lookup(&broker, "org.kiraos.windowserver", 1000u, &found) == KIRA_DMACH_ERR_SERVICE_NOT_FOUND);

    /* Re-registration of pruned name succeeds */
    CHECK(kira_dmach_xpc_register(&broker, "org.kiraos.windowserver", 101u, svc2, KIRA_DMACH_UID_ANY) == KIRA_DMACH_OK);
    CHECK(kira_dmach_xpc_lookup(&broker, "org.kiraos.windowserver", 5000u, &found) == KIRA_DMACH_OK);
    CHECK(found == svc2);
    CHECK(kira_dmach_xpc_unregister(&broker, "org.kiraos.windowserver", 101u) == KIRA_DMACH_OK);

    kira_dmach_broker_wipe(&broker);
    return 0;
}

int main(void)
{
    if (test_selftest() != 0) {
        return 1;
    }
    if (test_broker_lifecycle_and_null_guards() != 0) {
        return 1;
    }
    if (test_port_fifo_and_send_once() != 0) {
        return 1;
    }
    if (test_mach_msg2_domain_separation() != 0) {
        return 1;
    }
    if (test_mach_msg2_kobject_aux_rejection() != 0) {
        return 1;
    }
    if (test_mach_msg2_ool_port_array_and_desc_cap() != 0) {
        return 1;
    }
    if (test_port_generation_uaf_and_pool_drain() != 0) {
        return 1;
    }
    if (test_voucher_lifecycle_and_uaf() != 0) {
        return 1;
    }
    if (test_xpc_bootstrap_registry() != 0) {
        return 1;
    }

    printf("test_kira_darling_mach: ALL 9 SUITES PASSED\n");
    return 0;
}
