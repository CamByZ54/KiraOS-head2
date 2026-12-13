#include "kira_darling_mach.h"

#include <string.h>

/* Secure wipe resistant to dead-store elimination */
static void kira_dmach_secure_zero(void *ptr, size_t len)
{
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len > 0u) {
        *p++ = 0u;
        len--;
    }
}

static bool kira_dmach_is_init(const kira_dmach_broker_t *broker)
{
    return (broker != NULL) && (broker->magic == KIRA_DMACH_MAGIC);
}

static uint32_t kira_dmach_next_gen(kira_dmach_broker_t *broker)
{
    broker->next_generation++;
    if (broker->next_generation == 0u) {
        broker->next_generation = 1u;
    }
    return broker->next_generation;
}

static kira_dmach_port_t kira_dmach_make_port(uint32_t slot, uint32_t gen)
{
    return (((uint64_t)gen << 32) | (uint64_t)(slot + 1u));
}

static kira_dmach_voucher_t kira_dmach_make_voucher(uint32_t slot, uint32_t gen)
{
    return (((uint64_t)gen << 32) | (uint64_t)(slot + 1u));
}

static kira_dmach_err_t kira_dmach_resolve_port_const(
    const kira_dmach_broker_t *broker,
    kira_dmach_port_t handle,
    uint32_t *out_slot)
{
    uint32_t idx;
    uint32_t gen;
    const kira_dmach_port_entry_t *entry;

    if (handle == KIRA_DMACH_PORT_NULL) {
        return KIRA_DMACH_ERR_INVALID;
    }

    idx = KIRA_DMACH_HANDLE_INDEX(handle);
    gen = KIRA_DMACH_HANDLE_GEN(handle);
    if (idx == 0u || idx > KIRA_DMACH_MAX_PORTS || gen == 0u) {
        return KIRA_DMACH_ERR_INVALID;
    }

    entry = &broker->ports[idx - 1u];
    if (entry->generation != gen) {
        return KIRA_DMACH_ERR_STALE_GEN;
    }
    if (entry->active == 0u) {
        return KIRA_DMACH_ERR_PORT_DEAD;
    }

    if (out_slot != NULL) {
        *out_slot = idx - 1u;
    }
    return KIRA_DMACH_OK;
}

static kira_dmach_err_t kira_dmach_resolve_voucher_const(
    const kira_dmach_broker_t *broker,
    kira_dmach_voucher_t handle,
    uint32_t *out_slot)
{
    uint32_t idx;
    uint32_t gen;
    const kira_dmach_voucher_entry_t *entry;

    if (handle == KIRA_DMACH_VOUCHER_NULL) {
        return KIRA_DMACH_ERR_VOUCHER_INVALID;
    }

    idx = KIRA_DMACH_HANDLE_INDEX(handle);
    gen = KIRA_DMACH_HANDLE_GEN(handle);
    if (idx == 0u || idx > KIRA_DMACH_MAX_VOUCHERS || gen == 0u) {
        return KIRA_DMACH_ERR_VOUCHER_INVALID;
    }

    entry = &broker->vouchers[idx - 1u];
    if (entry->generation != gen) {
        return KIRA_DMACH_ERR_STALE_GEN;
    }
    if (entry->active == 0u || entry->refcount == 0u) {
        return KIRA_DMACH_ERR_VOUCHER_INVALID;
    }

    if (out_slot != NULL) {
        *out_slot = idx - 1u;
    }
    return KIRA_DMACH_OK;
}

static bool kira_dmach_valid_service_name(const char *name, size_t *out_len)
{
    size_t i = 0u;

    if (name == NULL || name[0] == '\0') {
        return false;
    }

    while (i < KIRA_DMACH_SERVICE_NAME_MAX && name[i] != '\0') {
        unsigned char c = (unsigned char)name[i];
        bool ok = ((c >= 'a' && c <= 'z') ||
                   (c >= 'A' && c <= 'Z') ||
                   (c >= '0' && c <= '9') ||
                   c == '.' || c == '_' || c == '-');
        if (!ok) {
            return false;
        }
        i++;
    }

    if (i == 0u || i >= KIRA_DMACH_SERVICE_NAME_MAX) {
        return false;
    }

    if (out_len != NULL) {
        *out_len = i;
    }
    return true;
}

static int16_t kira_dmach_pool_alloc(kira_dmach_broker_t *broker)
{
    uint32_t i;
    for (i = 0u; i < KIRA_DMACH_MSG_POOL_SIZE; i++) {
        if (broker->msg_pool[i].in_use == 0u) {
            broker->msg_pool[i].in_use = 1u;
            broker->msg_pool[i].next_idx = -1;
            return (int16_t)i;
        }
    }
    return -1;
}

static void kira_dmach_pool_free(kira_dmach_broker_t *broker, int16_t idx)
{
    if (idx < 0 || (uint32_t)idx >= KIRA_DMACH_MSG_POOL_SIZE) {
        return;
    }
    kira_dmach_secure_zero(&broker->msg_pool[idx], sizeof(broker->msg_pool[idx]));
    broker->msg_pool[idx].next_idx = -1;
}

kira_dmach_err_t kira_dmach_broker_init(
    kira_dmach_broker_t *broker,
    uint32_t hardening_flags)
{
    uint32_t i;

    if (broker == NULL) {
        return KIRA_DMACH_ERR_INVALID;
    }

    memset(broker, 0, sizeof(*broker));
    broker->magic = KIRA_DMACH_MAGIC;
    broker->hardening_flags = hardening_flags;
    broker->next_generation = 1u;

    for (i = 0u; i < KIRA_DMACH_MAX_PORTS; i++) {
        broker->ports[i].head_idx = -1;
        broker->ports[i].tail_idx = -1;
    }
    for (i = 0u; i < KIRA_DMACH_MSG_POOL_SIZE; i++) {
        broker->msg_pool[i].next_idx = -1;
    }

    return KIRA_DMACH_OK;
}

void kira_dmach_broker_wipe(kira_dmach_broker_t *broker)
{
    if (broker == NULL) {
        return;
    }
    kira_dmach_secure_zero(broker, sizeof(*broker));
}

kira_dmach_err_t kira_dmach_port_alloc(
    kira_dmach_broker_t *broker,
    uint32_t owner_pid,
    kira_dmach_port_kind_t kind,
    uint32_t rights,
    uint16_t queue_limit,
    kira_dmach_port_t *out_port)
{
    uint32_t i;

    if (!kira_dmach_is_init(broker)) {
        return KIRA_DMACH_ERR_NOT_INIT;
    }
    if (out_port == NULL) {
        return KIRA_DMACH_ERR_INVALID;
    }
    if (kind != KIRA_DMACH_PORT_KIND_USER && kind != KIRA_DMACH_PORT_KIND_SERVICE) {
        return KIRA_DMACH_ERR_INVALID;
    }
    if (rights == 0u || (rights & ~KIRA_DMACH_RIGHT_ALL) != 0u ||
        (rights & KIRA_DMACH_RIGHT_KOBJECT) != 0u) {
        return KIRA_DMACH_ERR_INVALID;
    }

    for (i = 0u; i < KIRA_DMACH_MAX_PORTS; i++) {
        if (broker->ports[i].active == 0u) {
            kira_dmach_port_entry_t *p = &broker->ports[i];
            uint32_t gen = kira_dmach_next_gen(broker);

            p->generation = gen;
            p->owner_pid = owner_pid;
            p->rights = rights;
            p->kind = (uint32_t)kind;
            p->head_idx = -1;
            p->tail_idx = -1;
            p->queue_len = 0u;
            p->queue_limit = (queue_limit == 0u) ? KIRA_DMACH_DEFAULT_QUEUE_LIMIT : queue_limit;
            p->active = 1u;
            p->send_once_burned = 0u;
            p->kobj_handler = NULL;
            p->kobj_ctx = NULL;

            broker->active_ports++;
            *out_port = kira_dmach_make_port(i, gen);
            return KIRA_DMACH_OK;
        }
    }

    return KIRA_DMACH_ERR_TABLE_FULL;
}

kira_dmach_err_t kira_dmach_port_alloc_kobject(
    kira_dmach_broker_t *broker,
    uint32_t owner_pid,
    uint32_t rights,
    kira_dmach_kobj_handler_fn handler,
    void *ctx,
    kira_dmach_port_t *out_port)
{
    uint32_t i;

    if (!kira_dmach_is_init(broker)) {
        return KIRA_DMACH_ERR_NOT_INIT;
    }
    if (out_port == NULL) {
        return KIRA_DMACH_ERR_INVALID;
    }
    if ((rights & ~KIRA_DMACH_RIGHT_ALL) != 0u ||
        (rights & KIRA_DMACH_RIGHT_KOBJECT) == 0u) {
        return KIRA_DMACH_ERR_INVALID;
    }

    for (i = 0u; i < KIRA_DMACH_MAX_PORTS; i++) {
        if (broker->ports[i].active == 0u) {
            kira_dmach_port_entry_t *p = &broker->ports[i];
            uint32_t gen = kira_dmach_next_gen(broker);

            p->generation = gen;
            p->owner_pid = owner_pid;
            p->rights = rights;
            p->kind = (uint32_t)KIRA_DMACH_PORT_KIND_KOBJECT;
            p->head_idx = -1;
            p->tail_idx = -1;
            p->queue_len = 0u;
            p->queue_limit = 0u;
            p->active = 1u;
            p->send_once_burned = 0u;
            p->kobj_handler = handler;
            p->kobj_ctx = ctx;

            broker->active_ports++;
            *out_port = kira_dmach_make_port(i, gen);
            return KIRA_DMACH_OK;
        }
    }

    return KIRA_DMACH_ERR_TABLE_FULL;
}

kira_dmach_err_t kira_dmach_port_destroy(
    kira_dmach_broker_t *broker,
    kira_dmach_port_t port)
{
    uint32_t slot = 0u;
    kira_dmach_err_t err;
    kira_dmach_port_entry_t *p;
    int16_t cur;

    if (!kira_dmach_is_init(broker)) {
        return KIRA_DMACH_ERR_NOT_INIT;
    }

    err = kira_dmach_resolve_port_const(broker, port, &slot);
    if (err != KIRA_DMACH_OK) {
        if (err == KIRA_DMACH_ERR_STALE_GEN) {
            broker->stats.rejected_stale_gen++;
        }
        return err;
    }

    p = &broker->ports[slot];
    cur = p->head_idx;
    while (cur >= 0 && (uint32_t)cur < KIRA_DMACH_MSG_POOL_SIZE) {
        int16_t next = broker->msg_pool[cur].next_idx;
        kira_dmach_pool_free(broker, cur);
        cur = next;
    }

    p->head_idx = -1;
    p->tail_idx = -1;
    p->queue_len = 0u;
    p->active = 0u;
    p->kind = (uint32_t)KIRA_DMACH_PORT_KIND_NONE;
    p->rights = 0u;
    p->owner_pid = 0u;
    p->send_once_burned = 0u;
    p->kobj_handler = NULL;
    p->kobj_ctx = NULL;
    /* Advance slot generation immediately so stale handles fail generation check */
    p->generation = kira_dmach_next_gen(broker);

    if (broker->active_ports > 0u) {
        broker->active_ports--;
    }
    return KIRA_DMACH_OK;
}

kira_dmach_err_t kira_dmach_port_validate(
    const kira_dmach_broker_t *broker,
    kira_dmach_port_t port,
    kira_dmach_port_kind_t *out_kind)
{
    uint32_t slot = 0u;
    kira_dmach_err_t err;

    if (!kira_dmach_is_init(broker)) {
        return KIRA_DMACH_ERR_NOT_INIT;
    }

    err = kira_dmach_resolve_port_const(broker, port, &slot);
    if (err != KIRA_DMACH_OK) {
        return err;
    }

    if (out_kind != NULL) {
        *out_kind = (kira_dmach_port_kind_t)broker->ports[slot].kind;
    }
    return KIRA_DMACH_OK;
}

kira_dmach_err_t kira_dmach_voucher_create(
    kira_dmach_broker_t *broker,
    uint32_t owner_pid,
    uint32_t owner_uid,
    int32_t importance,
    const uint8_t *attr,
    uint16_t attr_len,
    kira_dmach_voucher_t *out_voucher)
{
    uint32_t i;

    if (!kira_dmach_is_init(broker)) {
        return KIRA_DMACH_ERR_NOT_INIT;
    }
    if (out_voucher == NULL) {
        return KIRA_DMACH_ERR_INVALID;
    }
    if (attr_len > KIRA_DMACH_VOUCHER_ATTR_MAX) {
        return KIRA_DMACH_ERR_PAYLOAD_TOO_LARGE;
    }
    if (attr_len > 0u && attr == NULL) {
        return KIRA_DMACH_ERR_INVALID;
    }

    for (i = 0u; i < KIRA_DMACH_MAX_VOUCHERS; i++) {
        if (broker->vouchers[i].active == 0u) {
            kira_dmach_voucher_entry_t *v = &broker->vouchers[i];
            uint32_t gen = kira_dmach_next_gen(broker);

            memset(v->attr, 0, sizeof(v->attr));
            if (attr_len > 0u) {
                memcpy(v->attr, attr, (size_t)attr_len);
            }
            v->generation = gen;
            v->owner_pid = owner_pid;
            v->owner_uid = owner_uid;
            v->importance = importance;
            v->refcount = 1u;
            v->attr_len = attr_len;
            v->active = 1u;

            broker->active_vouchers++;
            *out_voucher = kira_dmach_make_voucher(i, gen);
            return KIRA_DMACH_OK;
        }
    }

    return KIRA_DMACH_ERR_TABLE_FULL;
}

kira_dmach_err_t kira_dmach_voucher_retain(
    kira_dmach_broker_t *broker,
    kira_dmach_voucher_t voucher)
{
    uint32_t slot = 0u;
    kira_dmach_err_t err;

    if (!kira_dmach_is_init(broker)) {
        return KIRA_DMACH_ERR_NOT_INIT;
    }

    err = kira_dmach_resolve_voucher_const(broker, voucher, &slot);
    if (err != KIRA_DMACH_OK) {
        if (err == KIRA_DMACH_ERR_STALE_GEN) {
            broker->stats.rejected_stale_gen++;
        }
        return err;
    }

    if (broker->vouchers[slot].refcount == UINT32_MAX) {
        return KIRA_DMACH_ERR_INVALID;
    }
    broker->vouchers[slot].refcount++;
    return KIRA_DMACH_OK;
}

kira_dmach_err_t kira_dmach_voucher_release(
    kira_dmach_broker_t *broker,
    kira_dmach_voucher_t voucher)
{
    uint32_t slot = 0u;
    kira_dmach_err_t err;
    kira_dmach_voucher_entry_t *v;

    if (!kira_dmach_is_init(broker)) {
        return KIRA_DMACH_ERR_NOT_INIT;
    }

    err = kira_dmach_resolve_voucher_const(broker, voucher, &slot);
    if (err != KIRA_DMACH_OK) {
        if (err == KIRA_DMACH_ERR_STALE_GEN) {
            broker->stats.rejected_stale_gen++;
        }
        return err;
    }

    v = &broker->vouchers[slot];
    v->refcount--;
    if (v->refcount == 0u) {
        kira_dmach_secure_zero(v->attr, sizeof(v->attr));
        v->active = 0u;
        v->owner_pid = 0u;
        v->owner_uid = 0u;
        v->importance = 0;
        v->attr_len = 0u;
        v->generation = kira_dmach_next_gen(broker);
        if (broker->active_vouchers > 0u) {
            broker->active_vouchers--;
        }
    }

    return KIRA_DMACH_OK;
}

kira_dmach_err_t kira_dmach_voucher_inspect(
    const kira_dmach_broker_t *broker,
    kira_dmach_voucher_t voucher,
    kira_dmach_voucher_info_t *out_info)
{
    uint32_t slot = 0u;
    kira_dmach_err_t err;
    const kira_dmach_voucher_entry_t *v;

    if (!kira_dmach_is_init(broker)) {
        return KIRA_DMACH_ERR_NOT_INIT;
    }
    if (out_info == NULL) {
        return KIRA_DMACH_ERR_INVALID;
    }

    err = kira_dmach_resolve_voucher_const(broker, voucher, &slot);
    if (err != KIRA_DMACH_OK) {
        return err;
    }

    v = &broker->vouchers[slot];
    memset(out_info, 0, sizeof(*out_info));
    out_info->generation = v->generation;
    out_info->owner_pid = v->owner_pid;
    out_info->owner_uid = v->owner_uid;
    out_info->importance = v->importance;
    out_info->refcount = v->refcount;
    out_info->attr_len = v->attr_len;
    if (v->attr_len > 0u) {
        memcpy(out_info->attr, v->attr, (size_t)v->attr_len);
    }
    return KIRA_DMACH_OK;
}

kira_dmach_err_t kira_dmach_msg2_send(
    kira_dmach_broker_t *broker,
    const kira_dmach_msg2_t *msg,
    kira_dmach_msg2_t *out_reply)
{
    bool is_kobj_call;
    bool is_send;
    uint32_t dest_slot = 0u;
    uint32_t i;
    kira_dmach_err_t err;
    kira_dmach_port_entry_t *dest;
    int16_t pool_idx;
    kira_dmach_msg2_t *dst_msg;

    if (!kira_dmach_is_init(broker)) {
        return KIRA_DMACH_ERR_NOT_INIT;
    }
    if (msg == NULL) {
        return KIRA_DMACH_ERR_INVALID;
    }
    if ((msg->options & ~KMACH64_KNOWN_OPTIONS_MASK) != 0ULL) {
        return KIRA_DMACH_ERR_INVALID;
    }

    is_kobj_call = ((msg->options & KMACH64_SEND_KOBJECT_CALL) != 0ULL);
    is_send = ((msg->options & KMACH64_SEND_MSG) != 0ULL);
    if (!is_kobj_call && !is_send) {
        return KIRA_DMACH_ERR_INVALID;
    }

    if (msg->payload_len > KIRA_DMACH_MAX_INLINE_DATA ||
        msg->aux_size > KIRA_DMACH_MAX_AUX_DATA) {
        return KIRA_DMACH_ERR_PAYLOAD_TOO_LARGE;
    }

    /* Hardening 1: Enforce desc_count <= 16 */
    if (msg->desc_count > KIRA_DMACH_MAX_DESCS) {
        broker->stats.rejected_desc_limit++;
        return KIRA_DMACH_ERR_DESC_LIMIT;
    }

    /* Hardening 2: Reject aux_size != 0 on kobject calls */
    if (is_kobj_call && msg->aux_size != 0u) {
        broker->stats.rejected_kobj_aux++;
        return KIRA_DMACH_ERR_KOBJ_AUX_FORBIDDEN;
    }

    /* Hardening 3: Verify destination port liveness & generation counter */
    err = kira_dmach_resolve_port_const(broker, msg->remote_port, &dest_slot);
    if (err != KIRA_DMACH_OK) {
        if (err == KIRA_DMACH_ERR_STALE_GEN) {
            broker->stats.rejected_stale_gen++;
        }
        return err;
    }
    dest = &broker->ports[dest_slot];

    /* Hardening 4: Strict kobject vs user/service queue domain separation */
    if (is_kobj_call && dest->kind != (uint32_t)KIRA_DMACH_PORT_KIND_KOBJECT) {
        broker->stats.rejected_domain_mismatch++;
        return KIRA_DMACH_ERR_DOMAIN_MISMATCH;
    }
    if (!is_kobj_call && dest->kind == (uint32_t)KIRA_DMACH_PORT_KIND_KOBJECT) {
        broker->stats.rejected_domain_mismatch++;
        return KIRA_DMACH_ERR_DOMAIN_MISMATCH;
    }

    /* Verify port rights */
    if (is_kobj_call) {
        if ((dest->rights & KIRA_DMACH_RIGHT_KOBJECT) == 0u) {
            return KIRA_DMACH_ERR_NO_RIGHTS;
        }
    } else {
        bool has_send = ((dest->rights & KIRA_DMACH_RIGHT_SEND) != 0u);
        bool has_once = ((dest->rights & KIRA_DMACH_RIGHT_SEND_ONCE) != 0u);
        if (!has_send && !has_once) {
            return KIRA_DMACH_ERR_NO_RIGHTS;
        }
        if (!has_send && has_once && dest->send_once_burned != 0u) {
            return KIRA_DMACH_ERR_NO_RIGHTS;
        }
    }

    /* Validate optional local reply port */
    if (msg->local_port != KIRA_DMACH_PORT_NULL) {
        err = kira_dmach_resolve_port_const(broker, msg->local_port, NULL);
        if (err != KIRA_DMACH_OK) {
            if (err == KIRA_DMACH_ERR_STALE_GEN) {
                broker->stats.rejected_stale_gen++;
            }
            return err;
        }
    }

    /* Validate optional voucher */
    if ((msg->options & KMACH64_SEND_VOUCHER) != 0ULL &&
        msg->voucher == KIRA_DMACH_VOUCHER_NULL) {
        return KIRA_DMACH_ERR_VOUCHER_INVALID;
    }
    if (msg->voucher != KIRA_DMACH_VOUCHER_NULL) {
        if ((broker->hardening_flags & KIRA_DMACH_HARDEN_STRICT_VOUCHER) != 0u &&
            (msg->options & KMACH64_SEND_VOUCHER) == 0ULL) {
            return KIRA_DMACH_ERR_VOUCHER_INVALID;
        }
        err = kira_dmach_resolve_voucher_const(broker, msg->voucher, NULL);
        if (err != KIRA_DMACH_OK) {
            if (err == KIRA_DMACH_ERR_STALE_GEN) {
                broker->stats.rejected_stale_gen++;
            }
            return err;
        }
    }

    /* Hardening 5: Validate descriptors & block OOL_PORT_ARRAY in hardened mode */
    for (i = 0u; i < msg->desc_count; i++) {
        const kira_dmach_desc_t *d = &msg->descs[i];
        switch (d->type) {
            case KIRA_DMACH_DESC_PORT:
                if (d->rights == 0u || (d->rights & ~KIRA_DMACH_RIGHT_ALL) != 0u) {
                    return KIRA_DMACH_ERR_INVALID;
                }
                err = kira_dmach_resolve_port_const(broker, d->port, NULL);
                if (err != KIRA_DMACH_OK) {
                    if (err == KIRA_DMACH_ERR_STALE_GEN) {
                        broker->stats.rejected_stale_gen++;
                    }
                    return err;
                }
                break;

            case KIRA_DMACH_DESC_OOL_DATA:
                if (d->ool_size == 0u) {
                    return KIRA_DMACH_ERR_INVALID;
                }
                break;

            case KIRA_DMACH_DESC_OOL_PORT_ARRAY:
                if ((broker->hardening_flags & KIRA_DMACH_HARDEN_OOL_PORT_ARRAY) != 0u) {
                    broker->stats.rejected_ool_port_array++;
                    return KIRA_DMACH_ERR_OOL_PORT_FORBIDDEN;
                }
                if (d->ool_count == 0u || d->ool_count > KIRA_DMACH_MAX_DESCS) {
                    return KIRA_DMACH_ERR_DESC_LIMIT;
                }
                break;

            default:
                return KIRA_DMACH_ERR_INVALID;
        }
    }

    /* Kobject synchronous dispatch path */
    if (is_kobj_call) {
        broker->stats.kobj_calls_handled++;
        if (dest->kobj_handler != NULL) {
            return dest->kobj_handler(msg, out_reply, dest->kobj_ctx);
        }
        if (out_reply != NULL) {
            memset(out_reply, 0, sizeof(*out_reply));
            out_reply->msgh_id = msg->msgh_id + 100u;
            out_reply->remote_port = msg->local_port;
        }
        return KIRA_DMACH_OK;
    }

    /* Userspace / XPC service FIFO queue path */
    if (dest->queue_len >= dest->queue_limit) {
        return KIRA_DMACH_ERR_QUEUE_FULL;
    }

    pool_idx = kira_dmach_pool_alloc(broker);
    if (pool_idx < 0) {
        return KIRA_DMACH_ERR_QUEUE_FULL;
    }

    dst_msg = &broker->msg_pool[pool_idx].msg;
    memset(dst_msg, 0, sizeof(*dst_msg));
    dst_msg->msgh_id = msg->msgh_id;
    dst_msg->sender_pid = msg->sender_pid;
    dst_msg->remote_port = msg->remote_port;
    dst_msg->local_port = msg->local_port;
    dst_msg->voucher = msg->voucher;
    dst_msg->options = msg->options;
    dst_msg->desc_count = msg->desc_count;
    dst_msg->payload_len = msg->payload_len;
    dst_msg->aux_size = msg->aux_size;

    if (msg->desc_count > 0u) {
        memcpy(dst_msg->descs, msg->descs,
               (size_t)msg->desc_count * sizeof(kira_dmach_desc_t));
    }
    if (msg->payload_len > 0u) {
        memcpy(dst_msg->payload, msg->payload, (size_t)msg->payload_len);
    }
    if (msg->aux_size > 0u) {
        memcpy(dst_msg->aux_data, msg->aux_data, (size_t)msg->aux_size);
    }

    if (dest->tail_idx < 0) {
        dest->head_idx = pool_idx;
        dest->tail_idx = pool_idx;
    } else {
        broker->msg_pool[dest->tail_idx].next_idx = pool_idx;
        dest->tail_idx = pool_idx;
    }
    dest->queue_len++;

    if ((dest->rights & KIRA_DMACH_RIGHT_SEND) == 0u &&
        (dest->rights & KIRA_DMACH_RIGHT_SEND_ONCE) != 0u) {
        dest->send_once_burned = 1u;
    }

    broker->stats.msgs_sent++;
    return KIRA_DMACH_OK;
}

kira_dmach_err_t kira_dmach_msg2_recv(
    kira_dmach_broker_t *broker,
    kira_dmach_port_t recv_port,
    kira_dmach_msg2_t *out_msg)
{
    uint32_t slot = 0u;
    kira_dmach_err_t err;
    kira_dmach_port_entry_t *p;
    int16_t head;

    if (!kira_dmach_is_init(broker)) {
        return KIRA_DMACH_ERR_NOT_INIT;
    }
    if (out_msg == NULL) {
        return KIRA_DMACH_ERR_INVALID;
    }

    err = kira_dmach_resolve_port_const(broker, recv_port, &slot);
    if (err != KIRA_DMACH_OK) {
        if (err == KIRA_DMACH_ERR_STALE_GEN) {
            broker->stats.rejected_stale_gen++;
        }
        return err;
    }

    p = &broker->ports[slot];
    if (p->kind == (uint32_t)KIRA_DMACH_PORT_KIND_KOBJECT) {
        broker->stats.rejected_domain_mismatch++;
        return KIRA_DMACH_ERR_DOMAIN_MISMATCH;
    }
    if ((p->rights & KIRA_DMACH_RIGHT_RECEIVE) == 0u) {
        return KIRA_DMACH_ERR_NO_RIGHTS;
    }
    if (p->head_idx < 0 || p->queue_len == 0u) {
        return KIRA_DMACH_ERR_QUEUE_EMPTY;
    }

    head = p->head_idx;
    *out_msg = broker->msg_pool[head].msg;
    p->head_idx = broker->msg_pool[head].next_idx;
    if (p->head_idx < 0) {
        p->tail_idx = -1;
    }
    p->queue_len--;

    kira_dmach_pool_free(broker, head);
    broker->stats.msgs_received++;
    return KIRA_DMACH_OK;
}

kira_dmach_err_t kira_dmach_xpc_register(
    kira_dmach_broker_t *broker,
    const char *service_name,
    uint32_t owner_pid,
    kira_dmach_port_t service_port,
    uint32_t required_uid)
{
    size_t name_len = 0u;
    uint32_t port_slot = 0u;
    uint32_t i;
    int32_t free_idx = -1;
    kira_dmach_err_t err;

    if (!kira_dmach_is_init(broker)) {
        return KIRA_DMACH_ERR_NOT_INIT;
    }
    if (!kira_dmach_valid_service_name(service_name, &name_len)) {
        return KIRA_DMACH_ERR_INVALID;
    }

    err = kira_dmach_resolve_port_const(broker, service_port, &port_slot);
    if (err != KIRA_DMACH_OK) {
        if (err == KIRA_DMACH_ERR_STALE_GEN) {
            broker->stats.rejected_stale_gen++;
        }
        return err;
    }

    /* Kobject ports must never be exposed as XPC userspace bootstrap services */
    if (broker->ports[port_slot].kind == (uint32_t)KIRA_DMACH_PORT_KIND_KOBJECT) {
        broker->stats.rejected_domain_mismatch++;
        return KIRA_DMACH_ERR_DOMAIN_MISMATCH;
    }

    for (i = 0u; i < KIRA_DMACH_MAX_SERVICES; i++) {
        if (broker->services[i].active != 0u) {
            if (strcmp(broker->services[i].name, service_name) == 0) {
                return KIRA_DMACH_ERR_SERVICE_EXISTS;
            }
        } else if (free_idx < 0) {
            free_idx = (int32_t)i;
        }
    }

    if (free_idx < 0) {
        return KIRA_DMACH_ERR_TABLE_FULL;
    }

    memset(&broker->services[free_idx], 0, sizeof(broker->services[free_idx]));
    memcpy(broker->services[free_idx].name, service_name, name_len);
    broker->services[free_idx].name[name_len] = '\0';
    broker->services[free_idx].port = service_port;
    broker->services[free_idx].owner_pid = owner_pid;
    broker->services[free_idx].required_uid = required_uid;
    broker->services[free_idx].active = 1u;
    broker->active_services++;

    return KIRA_DMACH_OK;
}

kira_dmach_err_t kira_dmach_xpc_lookup(
    kira_dmach_broker_t *broker,
    const char *service_name,
    uint32_t caller_uid,
    kira_dmach_port_t *out_port)
{
    uint32_t i;

    if (!kira_dmach_is_init(broker)) {
        return KIRA_DMACH_ERR_NOT_INIT;
    }
    if (!kira_dmach_valid_service_name(service_name, NULL) || out_port == NULL) {
        return KIRA_DMACH_ERR_INVALID;
    }

    for (i = 0u; i < KIRA_DMACH_MAX_SERVICES; i++) {
        kira_dmach_service_entry_t *svc = &broker->services[i];
        if (svc->active != 0u && strcmp(svc->name, service_name) == 0) {
            kira_dmach_err_t port_err;

            if (svc->required_uid != KIRA_DMACH_UID_ANY &&
                caller_uid != 0u &&
                caller_uid != svc->required_uid) {
                return KIRA_DMACH_ERR_PERMISSION;
            }

            port_err = kira_dmach_resolve_port_const(broker, svc->port, NULL);
            if (port_err != KIRA_DMACH_OK) {
                /* Auto-prune dead service entry instead of returning dangling port */
                kira_dmach_secure_zero(svc, sizeof(*svc));
                if (broker->active_services > 0u) {
                    broker->active_services--;
                }
                return KIRA_DMACH_ERR_PORT_DEAD;
            }

            *out_port = svc->port;
            return KIRA_DMACH_OK;
        }
    }

    return KIRA_DMACH_ERR_SERVICE_NOT_FOUND;
}

kira_dmach_err_t kira_dmach_xpc_unregister(
    kira_dmach_broker_t *broker,
    const char *service_name,
    uint32_t caller_pid)
{
    uint32_t i;

    if (!kira_dmach_is_init(broker)) {
        return KIRA_DMACH_ERR_NOT_INIT;
    }
    if (!kira_dmach_valid_service_name(service_name, NULL)) {
        return KIRA_DMACH_ERR_INVALID;
    }

    for (i = 0u; i < KIRA_DMACH_MAX_SERVICES; i++) {
        kira_dmach_service_entry_t *svc = &broker->services[i];
        if (svc->active != 0u && strcmp(svc->name, service_name) == 0) {
            if (caller_pid != 0u && caller_pid != svc->owner_pid) {
                return KIRA_DMACH_ERR_PERMISSION;
            }
            kira_dmach_secure_zero(svc, sizeof(*svc));
            if (broker->active_services > 0u) {
                broker->active_services--;
            }
            return KIRA_DMACH_OK;
        }
    }

    return KIRA_DMACH_ERR_SERVICE_NOT_FOUND;
}

kira_dmach_err_t kira_dmach_get_stats(
    const kira_dmach_broker_t *broker,
    kira_dmach_stats_t *out_stats)
{
    if (!kira_dmach_is_init(broker)) {
        return KIRA_DMACH_ERR_NOT_INIT;
    }
    if (out_stats == NULL) {
        return KIRA_DMACH_ERR_INVALID;
    }
    *out_stats = broker->stats;
    return KIRA_DMACH_OK;
}

static kira_dmach_err_t kira_dmach_selftest_kobj_cb(
    const kira_dmach_msg2_t *req,
    kira_dmach_msg2_t *reply,
    void *ctx)
{
    uint32_t *counter = (uint32_t *)ctx;
    if (counter != NULL) {
        (*counter)++;
    }
    if (reply != NULL && req != NULL) {
        memset(reply, 0, sizeof(*reply));
        reply->msgh_id = req->msgh_id + 100u;
        reply->payload_len = 4u;
        reply->payload[0] = 0x4Bu;
        reply->payload[1] = 0x4Fu;
        reply->payload[2] = 0x42u;
        reply->payload[3] = 0x4Au;
    }
    return KIRA_DMACH_OK;
}

int kira_darling_mach_selftest(void)
{
    kira_dmach_broker_t broker;
    kira_dmach_port_t user_port = KIRA_DMACH_PORT_NULL;
    kira_dmach_port_t kobj_port = KIRA_DMACH_PORT_NULL;
    kira_dmach_port_t svc_port = KIRA_DMACH_PORT_NULL;
    kira_dmach_port_t looked_up = KIRA_DMACH_PORT_NULL;
    kira_dmach_port_t reused_port = KIRA_DMACH_PORT_NULL;
    kira_dmach_voucher_t voucher = KIRA_DMACH_VOUCHER_NULL;
    kira_dmach_msg2_t msg;
    kira_dmach_msg2_t reply;
    kira_dmach_msg2_t rx;
    kira_dmach_stats_t stats;
    uint32_t kobj_hits = 0u;
    const uint8_t attr[4] = { 0xDEu, 0xADu, 0xBEu, 0xEFu };
    const uint8_t body[4] = { 'K', 'I', 'R', 'A' };

    if (kira_dmach_broker_init(&broker, KIRA_DMACH_HARDEN_ALL) != KIRA_DMACH_OK) {
        return -1;
    }

    if (kira_dmach_port_alloc(&broker, 100u, KIRA_DMACH_PORT_KIND_USER,
                              KIRA_DMACH_RIGHT_SEND | KIRA_DMACH_RIGHT_RECEIVE,
                              4u, &user_port) != KIRA_DMACH_OK) {
        return -2;
    }

    if (kira_dmach_port_alloc_kobject(&broker, 1u, KIRA_DMACH_RIGHT_KOBJECT,
                                      kira_dmach_selftest_kobj_cb, &kobj_hits,
                                      &kobj_port) != KIRA_DMACH_OK) {
        return -3;
    }

    if (kira_dmach_voucher_create(&broker, 100u, 1000u, 5, attr, 4u,
                                  &voucher) != KIRA_DMACH_OK) {
        return -4;
    }

    /* 1. Valid user IPC with voucher */
    memset(&msg, 0, sizeof(msg));
    msg.msgh_id = 42u;
    msg.sender_pid = 100u;
    msg.remote_port = user_port;
    msg.voucher = voucher;
    msg.options = KMACH64_SEND_MSG | KMACH64_SEND_VOUCHER;
    msg.payload_len = 4u;
    memcpy(msg.payload, body, 4u);

    if (kira_dmach_msg2_send(&broker, &msg, NULL) != KIRA_DMACH_OK) {
        return -5;
    }
    if (kira_dmach_msg2_recv(&broker, user_port, &rx) != KIRA_DMACH_OK ||
        rx.msgh_id != 42u || rx.voucher != voucher || rx.payload_len != 4u ||
        memcmp(rx.payload, body, 4u) != 0) {
        return -6;
    }

    /* 2. Reject KMACH64_SEND_KOBJECT_CALL targeting a user queue port */
    memset(&msg, 0, sizeof(msg));
    msg.msgh_id = 77u;
    msg.remote_port = user_port;
    msg.options = KMACH64_SEND_KOBJECT_CALL;
    if (kira_dmach_msg2_send(&broker, &msg, NULL) != KIRA_DMACH_ERR_DOMAIN_MISMATCH) {
        return -7;
    }

    /* 3. Reject aux_size != 0 on kobject call */
    memset(&msg, 0, sizeof(msg));
    msg.msgh_id = 78u;
    msg.remote_port = kobj_port;
    msg.options = KMACH64_SEND_KOBJECT_CALL;
    msg.aux_size = 8u;
    if (kira_dmach_msg2_send(&broker, &msg, NULL) != KIRA_DMACH_ERR_KOBJ_AUX_FORBIDDEN) {
        return -8;
    }

    /* 4. Valid kobject call with aux_size == 0 */
    msg.aux_size = 0u;
    if (kira_dmach_msg2_send(&broker, &msg, &reply) != KIRA_DMACH_OK ||
        kobj_hits != 1u || reply.msgh_id != 178u) {
        return -9;
    }

    /* 5. Reject OOL_PORT_ARRAY in hardened mode */
    memset(&msg, 0, sizeof(msg));
    msg.msgh_id = 79u;
    msg.remote_port = user_port;
    msg.options = KMACH64_SEND_MSG;
    msg.desc_count = 1u;
    msg.descs[0].type = KIRA_DMACH_DESC_OOL_PORT_ARRAY;
    msg.descs[0].ool_count = 2u;
    if (kira_dmach_msg2_send(&broker, &msg, NULL) != KIRA_DMACH_ERR_OOL_PORT_FORBIDDEN) {
        return -10;
    }

    /* 6. Reject desc_count > 16 */
    memset(&msg, 0, sizeof(msg));
    msg.msgh_id = 80u;
    msg.remote_port = user_port;
    msg.options = KMACH64_SEND_MSG;
    msg.desc_count = KIRA_DMACH_MAX_DESCS + 1u;
    if (kira_dmach_msg2_send(&broker, &msg, NULL) != KIRA_DMACH_ERR_DESC_LIMIT) {
        return -11;
    }

    /* 7. Generation counter prevents UAF / port-name reuse */
    if (kira_dmach_port_destroy(&broker, user_port) != KIRA_DMACH_OK) {
        return -12;
    }
    if (kira_dmach_port_alloc(&broker, 200u, KIRA_DMACH_PORT_KIND_USER,
                              KIRA_DMACH_RIGHT_SEND | KIRA_DMACH_RIGHT_RECEIVE,
                              4u, &reused_port) != KIRA_DMACH_OK) {
        return -13;
    }
    if (KIRA_DMACH_HANDLE_INDEX(reused_port) != KIRA_DMACH_HANDLE_INDEX(user_port) ||
        KIRA_DMACH_HANDLE_GEN(reused_port) == KIRA_DMACH_HANDLE_GEN(user_port)) {
        return -14;
    }
    memset(&msg, 0, sizeof(msg));
    msg.msgh_id = 81u;
    msg.remote_port = user_port; /* Stale handle */
    msg.options = KMACH64_SEND_MSG;
    if (kira_dmach_msg2_send(&broker, &msg, NULL) != KIRA_DMACH_ERR_STALE_GEN) {
        return -15;
    }

    /* 8. XPC bootstrap register, ACL lookup, and unregister */
    if (kira_dmach_port_alloc(&broker, 300u, KIRA_DMACH_PORT_KIND_SERVICE,
                              KIRA_DMACH_RIGHT_SEND | KIRA_DMACH_RIGHT_RECEIVE,
                              4u, &svc_port) != KIRA_DMACH_OK) {
        return -16;
    }
    if (kira_dmach_xpc_register(&broker, "org.kiraos.securityd", 300u,
                                svc_port, 1000u) != KIRA_DMACH_OK) {
        return -17;
    }
    if (kira_dmach_xpc_lookup(&broker, "org.kiraos.securityd", 2000u,
                              &looked_up) != KIRA_DMACH_ERR_PERMISSION) {
        return -18;
    }
    if (kira_dmach_xpc_lookup(&broker, "org.kiraos.securityd", 1000u,
                              &looked_up) != KIRA_DMACH_OK ||
        looked_up != svc_port) {
        return -19;
    }
    if (kira_dmach_xpc_unregister(&broker, "org.kiraos.securityd", 300u) != KIRA_DMACH_OK) {
        return -20;
    }

    if (kira_dmach_get_stats(&broker, &stats) != KIRA_DMACH_OK ||
        stats.rejected_domain_mismatch == 0u ||
        stats.rejected_kobj_aux == 0u ||
        stats.rejected_ool_port_array == 0u ||
        stats.rejected_desc_limit == 0u ||
        stats.rejected_stale_gen == 0u) {
        return -21;
    }

    if (kira_dmach_voucher_release(&broker, voucher) != KIRA_DMACH_OK) {
        return -22;
    }

    kira_dmach_broker_wipe(&broker);
    return 0;
}
