#ifndef KIRA_NFTABLES_H
#define KIRA_NFTABLES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * KiraOS v2.5.0 Zero-Iptables nftables-style Firewall Rule Compiler
 * & Packet Verdict Engine
 * ========================================================================= */

#define KIRA_NFT_MAX_NAME            32u
#define KIRA_NFT_MAX_LOG_PREFIX      32u
#define KIRA_NFT_MAX_INSNS           16u
#define KIRA_NFT_MAX_RULES_PER_CHAIN 64u
#define KIRA_NFT_MAX_CHAINS_PER_TABLE 8u
#define KIRA_NFT_MAX_TABLES          4u

/* Protocol identifiers (matching IANA IPv4 protocol numbers) */
typedef enum {
    KIRA_NFT_PROTO_ANY  = 0u,
    KIRA_NFT_PROTO_ICMP = 1u,
    KIRA_NFT_PROTO_TCP  = 6u,
    KIRA_NFT_PROTO_UDP  = 17u
} kira_nft_proto_t;

/* Default chain policy */
typedef enum {
    KIRA_NFT_POLICY_ACCEPT = 0,
    KIRA_NFT_POLICY_DROP   = 1
} kira_nft_policy_t;

/* Packet verdict */
typedef enum {
    KIRA_NFT_VERDICT_ACCEPT     = 0,
    KIRA_NFT_VERDICT_DROP       = 1,
    KIRA_NFT_VERDICT_REJECT     = 2,
    KIRA_NFT_VERDICT_LOG_ACCEPT = 3
} kira_nft_verdict_t;

/* Netfilter-style hook points */
typedef enum {
    KIRA_NFT_HOOK_PREROUTING  = 0,
    KIRA_NFT_HOOK_INPUT       = 1,
    KIRA_NFT_HOOK_FORWARD     = 2,
    KIRA_NFT_HOOK_OUTPUT      = 3,
    KIRA_NFT_HOOK_POSTROUTING = 4
} kira_nft_hook_t;

/* Table address family */
typedef enum {
    KIRA_NFT_FAMILY_INET = 0,
    KIRA_NFT_FAMILY_IP   = 1
} kira_nft_family_t;

/* Connection tracking state bitmask */
typedef enum {
    KIRA_NFT_CT_ANY         = 0u,
    KIRA_NFT_CT_NEW         = (1u << 0),
    KIRA_NFT_CT_ESTABLISHED = (1u << 1),
    KIRA_NFT_CT_RELATED     = (1u << 2),
    KIRA_NFT_CT_INVALID     = (1u << 3)
} kira_nft_ct_state_t;

/* Rule match field bitmask */
#define KIRA_NFT_MATCH_PROTO    (1u << 0)
#define KIRA_NFT_MATCH_SADDR    (1u << 1)
#define KIRA_NFT_MATCH_DADDR    (1u << 2)
#define KIRA_NFT_MATCH_SPORT    (1u << 3)
#define KIRA_NFT_MATCH_DPORT    (1u << 4)
#define KIRA_NFT_MATCH_CTSTATE  (1u << 5)

/* Error codes */
typedef enum {
    KIRA_NFT_OK             =  0,
    KIRA_NFT_ERR_INVAL      = -1,
    KIRA_NFT_ERR_SYNTAX     = -2,
    KIRA_NFT_ERR_FULL       = -3,
    KIRA_NFT_ERR_NOT_FOUND  = -4,
    KIRA_NFT_ERR_EXISTS     = -5,
    KIRA_NFT_ERR_RANGE      = -6,
    KIRA_NFT_ERR_BUF_SMALL  = -7
} kira_nft_err_t;

/* Compiled VM opcodes (nftables expression bytecode) */
typedef enum {
    KIRA_NFT_OP_NOP           = 0,
    KIRA_NFT_OP_MATCH_PROTO   = 1,
    KIRA_NFT_OP_MATCH_SADDR   = 2,
    KIRA_NFT_OP_MATCH_DADDR   = 3,
    KIRA_NFT_OP_MATCH_SPORT   = 4,
    KIRA_NFT_OP_MATCH_DPORT   = 5,
    KIRA_NFT_OP_MATCH_CTSTATE = 6,
    KIRA_NFT_OP_VERDICT       = 7
} kira_nft_opcode_t;

/* Single compiled bytecode instruction */
typedef struct {
    uint8_t  op;
    uint8_t  flags;
    uint16_t arg16;
    uint32_t imm1;
    uint32_t imm2;
} kira_nft_insn_t;

/* IPv4 CIDR prefix (host byte order, addr pre-masked with mask) */
typedef struct {
    uint32_t addr;
    uint32_t mask;
    uint8_t  prefixlen;
} kira_nft_cidr_t;

/* Inclusive L4 port range [min_port, max_port] */
typedef struct {
    uint16_t min_port;
    uint16_t max_port;
} kira_nft_port_range_t;

/* Packet metadata passed into the verdict engine */
typedef struct {
    uint32_t saddr;    /* Source IPv4 in host byte order */
    uint32_t daddr;    /* Dest IPv4 in host byte order */
    uint16_t sport;    /* Source port (0 for ICMP) */
    uint16_t dport;    /* Dest port (0 for ICMP) */
    uint8_t  proto;    /* kira_nft_proto_t */
    uint8_t  ct_state; /* Single kira_nft_ct_state_t flag */
    uint32_t length;   /* Packet length in bytes for counters */
} kira_nft_packet_t;

/* Firewall rule (high-level spec + compiled bytecode + counters) */
typedef struct {
    uint32_t              handle;
    uint32_t              match_mask;
    kira_nft_proto_t      proto;
    kira_nft_cidr_t       saddr;
    kira_nft_cidr_t       daddr;
    kira_nft_port_range_t sport;
    kira_nft_port_range_t dport;
    uint32_t              ct_state_mask;
    kira_nft_verdict_t    verdict;
    char                  log_prefix[KIRA_NFT_MAX_LOG_PREFIX];

    /* Compiled expression bytecode */
    kira_nft_insn_t       insns[KIRA_NFT_MAX_INSNS];
    uint8_t               insn_count;
    bool                  compiled;

    /* Per-rule hit counters */
    uint64_t              packets;
    uint64_t              bytes;
} kira_nft_rule_t;

/* Optional evaluation trace output */
typedef struct {
    kira_nft_verdict_t verdict;
    bool               matched_rule;
    uint32_t           rule_handle;
    uint32_t           rule_index;
    const char        *chain_name;
    const char        *log_prefix;
} kira_nft_eval_result_t;

/* Optional log callback invoked on KIRA_NFT_VERDICT_LOG_ACCEPT */
typedef void (*kira_nft_log_fn_t)(const char *chain_name,
                                  const kira_nft_rule_t *rule,
                                  const kira_nft_packet_t *pkt,
                                  void *user_data);

/* Firewall chain */
typedef struct {
    char              name[KIRA_NFT_MAX_NAME];
    kira_nft_hook_t   hook;
    int32_t           priority;
    kira_nft_policy_t policy;
    bool              active;

    kira_nft_rule_t   rules[KIRA_NFT_MAX_RULES_PER_CHAIN];
    size_t            rule_count;
    uint32_t          next_handle;

    /* Default policy & total chain counters */
    uint64_t          policy_packets;
    uint64_t          policy_bytes;
    uint64_t          total_packets;
    uint64_t          total_bytes;

    /* Optional per-chain log hook */
    kira_nft_log_fn_t log_cb;
    void             *log_user_data;
} kira_nft_chain_t;

/* Firewall table */
typedef struct {
    char              name[KIRA_NFT_MAX_NAME];
    kira_nft_family_t family;
    bool              active;

    kira_nft_chain_t  chains[KIRA_NFT_MAX_CHAINS_PER_TABLE];
    size_t            chain_count;
} kira_nft_table_t;

/* Top-level firewall ruleset engine */
typedef struct {
    kira_nft_table_t  tables[KIRA_NFT_MAX_TABLES];
    size_t            table_count;
    kira_nft_log_fn_t global_log_cb;
    void             *global_log_user_data;
} kira_nft_engine_t;

/* =========================================================================
 * IPv4 & CIDR Helpers
 * ========================================================================= */

uint32_t       kira_nft_ipv4(uint8_t a, uint8_t b, uint8_t c, uint8_t d);
uint32_t       kira_nft_prefix_mask(uint8_t prefixlen);
kira_nft_err_t kira_nft_parse_ipv4(const char *str, uint32_t *out_ip);
kira_nft_err_t kira_nft_parse_cidr(const char *str, kira_nft_cidr_t *out_cidr);
kira_nft_err_t kira_nft_format_ipv4(uint32_t ip, char *buf, size_t buf_len);
kira_nft_err_t kira_nft_format_cidr(const kira_nft_cidr_t *cidr, char *buf, size_t buf_len);
bool           kira_nft_cidr_match(const kira_nft_cidr_t *cidr, uint32_t ip);

/* =========================================================================
 * Rule Parser, Compiler & Formatter
 * ========================================================================= */

void           kira_nft_rule_init(kira_nft_rule_t *rule);
kira_nft_err_t kira_nft_compile_rule(kira_nft_rule_t *rule);
kira_nft_err_t kira_nft_parse_rule(const char *rule_text, kira_nft_rule_t *out_rule);
kira_nft_err_t kira_nft_format_rule(const kira_nft_rule_t *rule, char *buf, size_t buf_len);

/* =========================================================================
 * Engine, Table, Chain & Rule Management
 * ========================================================================= */

void              kira_nft_engine_init(kira_nft_engine_t *engine);
void              kira_nft_set_log_callback(kira_nft_engine_t *engine,
                                            kira_nft_log_fn_t cb,
                                            void *user_data);

kira_nft_err_t    kira_nft_table_add(kira_nft_engine_t *engine,
                                     const char *name,
                                     kira_nft_family_t family,
                                     kira_nft_table_t **out_table);
kira_nft_table_t *kira_nft_table_find(kira_nft_engine_t *engine, const char *name);
kira_nft_err_t    kira_nft_table_delete(kira_nft_engine_t *engine, const char *name);

void              kira_nft_chain_init(kira_nft_chain_t *chain,
                                      const char *name,
                                      kira_nft_hook_t hook,
                                      int32_t priority,
                                      kira_nft_policy_t policy);
kira_nft_err_t    kira_nft_chain_add(kira_nft_table_t *table,
                                     const char *name,
                                     kira_nft_hook_t hook,
                                     int32_t priority,
                                     kira_nft_policy_t policy,
                                     kira_nft_chain_t **out_chain);
kira_nft_chain_t *kira_nft_chain_find(kira_nft_table_t *table, const char *name);
kira_nft_err_t    kira_nft_chain_delete(kira_nft_table_t *table, const char *name);
kira_nft_err_t    kira_nft_chain_set_policy(kira_nft_chain_t *chain, kira_nft_policy_t policy);
void              kira_nft_chain_flush(kira_nft_chain_t *chain);
void              kira_nft_chain_reset_counters(kira_nft_chain_t *chain);
void              kira_nft_chain_set_log_callback(kira_nft_chain_t *chain,
                                                  kira_nft_log_fn_t cb,
                                                  void *user_data);

kira_nft_err_t    kira_nft_rule_append(kira_nft_chain_t *chain,
                                       const kira_nft_rule_t *rule,
                                       uint32_t *out_handle);
kira_nft_err_t    kira_nft_rule_insert(kira_nft_chain_t *chain,
                                       size_t index,
                                       const kira_nft_rule_t *rule,
                                       uint32_t *out_handle);
kira_nft_err_t    kira_nft_rule_add_text(kira_nft_chain_t *chain,
                                         const char *rule_text,
                                         uint32_t *out_handle);
kira_nft_err_t    kira_nft_rule_delete(kira_nft_chain_t *chain, uint32_t handle);
kira_nft_rule_t  *kira_nft_rule_find(kira_nft_chain_t *chain, uint32_t handle);

/* =========================================================================
 * Fast Packet Verdict Evaluation
 * ========================================================================= */

kira_nft_verdict_t kira_nft_eval_packet(kira_nft_chain_t *chain,
                                        const kira_nft_packet_t *pkt,
                                        kira_nft_eval_result_t *out_res);

kira_nft_verdict_t kira_nft_eval_table(kira_nft_table_t *table,
                                       kira_nft_hook_t hook,
                                       const kira_nft_packet_t *pkt,
                                       kira_nft_eval_result_t *out_res);

kira_nft_verdict_t kira_nft_eval_engine(kira_nft_engine_t *engine,
                                        kira_nft_hook_t hook,
                                        const kira_nft_packet_t *pkt,
                                        kira_nft_eval_result_t *out_res);

/* =========================================================================
 * String Conversion Utilities
 * ========================================================================= */

const char *kira_nft_verdict_str(kira_nft_verdict_t verdict);
const char *kira_nft_policy_str(kira_nft_policy_t policy);
const char *kira_nft_proto_str(kira_nft_proto_t proto);
const char *kira_nft_hook_str(kira_nft_hook_t hook);
const char *kira_nft_err_str(kira_nft_err_t err);

/* =========================================================================
 * RFC-W13: NETLINK_NETFILTER Atomic Batch Serializer
 * ========================================================================= */

#define KIRA_NFT_NLMSG_HDRLEN         16u
#define KIRA_NFT_NFGENMSG_LEN         4u
#define KIRA_NFT_NLA_HDRLEN           4u
#define KIRA_NFT_NL_ALIGN(len)        (((size_t)(len) + 3u) & ~(size_t)3u)

#define KIRA_NFT_NLM_F_REQUEST        0x0001u
#define KIRA_NFT_NLM_F_ACK            0x0004u
#define KIRA_NFT_NLM_F_CREATE         0x0400u

#define KIRA_NFT_NFNL_SUBSYS_NFTABLES 10u
#define KIRA_NFT_NFNL_MSG_BATCH_BEGIN 0x0010u
#define KIRA_NFT_NFNL_MSG_BATCH_END   0x0011u
#define KIRA_NFT_NFNETLINK_V0         0u

#define KIRA_NFT_NFPROTO_UNSPEC       0u
#define KIRA_NFT_NFPROTO_INET         1u
#define KIRA_NFT_NFPROTO_IPV4         2u

#define KIRA_NFT_MSG_NEWTABLE         ((uint16_t)((KIRA_NFT_NFNL_SUBSYS_NFTABLES << 8) | 0u))
#define KIRA_NFT_MSG_NEWCHAIN         ((uint16_t)((KIRA_NFT_NFNL_SUBSYS_NFTABLES << 8) | 3u))

#define KIRA_NFT_NFTA_TABLE_NAME      1u
#define KIRA_NFT_NFTA_CHAIN_TABLE     1u
#define KIRA_NFT_NFTA_CHAIN_NAME      3u

int kira_nft_serialize_nl_batch(const kira_nft_engine_t *rs,
                                uint8_t *out_buf,
                                size_t out_cap,
                                size_t *out_len);

/* =========================================================================
 * Wave 12 N11: KiraNetCapsule Intent-Scoped socket cgroupv2 Egress Builder
 * ========================================================================= */

#define KIRA_NFT_CAPSULE_CGROUP_MAX   128u
#define KIRA_NFT_CAPSULE_MAX_PORTS    16u

typedef struct {
    char     cgroup_path[128];
    uint16_t allowed_tcp_ports[16];
    size_t   port_count;
    uint8_t  block_private_cidrs;
} kira_nft_capsule_egress_t;

int kira_nft_validate_cgroup_path(const char *path);
int kira_nft_format_capsule_egress(const kira_nft_capsule_egress_t *cfg,
                                   char *out,
                                   size_t out_cap);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_NFTABLES_H */
