#include "kira_nftables.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static int g_checks = 0;

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        return 1; \
    } \
    g_checks++; \
} while (0)

typedef struct {
    uint32_t count;
    char     last_chain[KIRA_NFT_MAX_NAME];
    char     last_prefix[KIRA_NFT_MAX_LOG_PREFIX];
    uint32_t last_handle;
    uint32_t last_len;
} test_log_ctx_t;

static void test_log_callback(const char *chain_name,
                              const kira_nft_rule_t *rule,
                              const kira_nft_packet_t *pkt,
                              void *user_data) {
    test_log_ctx_t *ctx = (test_log_ctx_t *)user_data;
    ctx->count++;
    snprintf(ctx->last_chain, sizeof(ctx->last_chain), "%s", chain_name ? chain_name : "");
    snprintf(ctx->last_prefix, sizeof(ctx->last_prefix), "%s", rule->log_prefix);
    ctx->last_handle = rule->handle;
    ctx->last_len = pkt->length;
}

static int test_ipv4_and_cidr(void) {
    uint32_t ip = 0u;
    kira_nft_cidr_t cidr;
    char buf[32];

    CHECK(kira_nft_parse_ipv4("10.0.0.1", &ip) == KIRA_NFT_OK);
    CHECK(ip == kira_nft_ipv4(10, 0, 0, 1));
    CHECK(kira_nft_format_ipv4(ip, buf, sizeof(buf)) == KIRA_NFT_OK);
    CHECK(strcmp(buf, "10.0.0.1") == 0);

    CHECK(kira_nft_parse_cidr("10.12.34.56/8", &cidr) == KIRA_NFT_OK);
    CHECK(cidr.prefixlen == 8u);
    CHECK(cidr.mask == 0xFF000000u);
    CHECK(cidr.addr == kira_nft_ipv4(10, 0, 0, 0));
    CHECK(kira_nft_cidr_match(&cidr, kira_nft_ipv4(10, 255, 255, 254)));
    CHECK(!kira_nft_cidr_match(&cidr, kira_nft_ipv4(11, 0, 0, 1)));
    CHECK(kira_nft_format_cidr(&cidr, buf, sizeof(buf)) == KIRA_NFT_OK);
    CHECK(strcmp(buf, "10.0.0.0/8") == 0);

    /* /0 matches all IPv4 addresses without UB */
    CHECK(kira_nft_parse_cidr("0.0.0.0/0", &cidr) == KIRA_NFT_OK);
    CHECK(cidr.mask == 0u);
    CHECK(kira_nft_cidr_match(&cidr, kira_nft_ipv4(203, 0, 113, 9)));

    /* Bare IP defaults to /32 */
    CHECK(kira_nft_parse_cidr("192.168.1.42", &cidr) == KIRA_NFT_OK);
    CHECK(cidr.prefixlen == 32u);
    CHECK(cidr.mask == 0xFFFFFFFFu);
    CHECK(kira_nft_cidr_match(&cidr, kira_nft_ipv4(192, 168, 1, 42)));
    CHECK(!kira_nft_cidr_match(&cidr, kira_nft_ipv4(192, 168, 1, 43)));

    /* Error cases */
    CHECK(kira_nft_parse_ipv4("256.0.0.1", &ip) == KIRA_NFT_ERR_SYNTAX);
    CHECK(kira_nft_parse_ipv4("10.0.0", &ip) == KIRA_NFT_ERR_SYNTAX);
    CHECK(kira_nft_parse_ipv4("10.0.0.1.2", &ip) == KIRA_NFT_ERR_SYNTAX);
    CHECK(kira_nft_parse_cidr("10.0.0.0/33", &cidr) == KIRA_NFT_ERR_RANGE);
    CHECK(kira_nft_parse_cidr("10.0.0.0/", &cidr) == KIRA_NFT_ERR_SYNTAX);
    return 0;
}

static int test_rule_parser_and_compiler(void) {
    kira_nft_rule_t r;
    char formatted[160];

    /* Prompt example 1: tcp dport 443 saddr 10.0.0.0/8 accept */
    CHECK(kira_nft_parse_rule("tcp dport 443 saddr 10.0.0.0/8 accept", &r) == KIRA_NFT_OK);
    CHECK(r.compiled);
    CHECK(r.proto == KIRA_NFT_PROTO_TCP);
    CHECK((r.match_mask & KIRA_NFT_MATCH_DPORT) != 0u);
    CHECK(r.dport.min_port == 443u && r.dport.max_port == 443u);
    CHECK((r.match_mask & KIRA_NFT_MATCH_SADDR) != 0u);
    CHECK(r.saddr.addr == kira_nft_ipv4(10, 0, 0, 0) && r.saddr.prefixlen == 8u);
    CHECK(r.verdict == KIRA_NFT_VERDICT_ACCEPT);
    CHECK(r.insn_count == 4u); /* proto, dport, saddr, verdict */
    CHECK(kira_nft_format_rule(&r, formatted, sizeof(formatted)) == KIRA_NFT_OK);
    CHECK(strstr(formatted, "tcp") != NULL && strstr(formatted, "443") != NULL);

    /* Prompt example 2: udp dport 51820 accept */
    CHECK(kira_nft_parse_rule("udp dport 51820 accept", &r) == KIRA_NFT_OK);
    CHECK(r.proto == KIRA_NFT_PROTO_UDP);
    CHECK(r.dport.min_port == 51820u && r.dport.max_port == 51820u);
    CHECK(r.verdict == KIRA_NFT_VERDICT_ACCEPT);

    /* Prompt example 3: icmp drop */
    CHECK(kira_nft_parse_rule("icmp drop", &r) == KIRA_NFT_OK);
    CHECK(r.proto == KIRA_NFT_PROTO_ICMP);
    CHECK(r.verdict == KIRA_NFT_VERDICT_DROP);

    /* Port ranges (both '..' and '-'), ct state, daddr, log prefix */
    CHECK(kira_nft_parse_rule(
              "ip saddr 192.168.10.0/24 ip daddr 172.16.0.1/32 tcp sport 1024-65535 dport 8000..8080 ct state new,established counter log prefix \"API_GW\" accept",
              &r) == KIRA_NFT_OK);
    CHECK(r.proto == KIRA_NFT_PROTO_TCP);
    CHECK(r.sport.min_port == 1024u && r.sport.max_port == 65535u);
    CHECK(r.dport.min_port == 8000u && r.dport.max_port == 8080u);
    CHECK(r.ct_state_mask == (KIRA_NFT_CT_NEW | KIRA_NFT_CT_ESTABLISHED));
    CHECK(r.verdict == KIRA_NFT_VERDICT_LOG_ACCEPT);
    CHECK(strcmp(r.log_prefix, "API_GW") == 0);

    /* Reject invalid rules */
    CHECK(kira_nft_parse_rule("", &r) == KIRA_NFT_ERR_SYNTAX);
    CHECK(kira_nft_parse_rule("tcp dport 443", &r) == KIRA_NFT_ERR_SYNTAX); /* missing verdict */
    CHECK(kira_nft_parse_rule("tcp dport 9000..8000 accept", &r) == KIRA_NFT_ERR_SYNTAX);
    CHECK(kira_nft_parse_rule("tcp dport 70000 accept", &r) == KIRA_NFT_ERR_SYNTAX);
    CHECK(kira_nft_parse_rule("icmp dport 80 drop", &r) == KIRA_NFT_ERR_INVAL);
    CHECK(kira_nft_parse_rule("tcp accept drop", &r) == KIRA_NFT_ERR_SYNTAX);
    CHECK(kira_nft_parse_rule("bogus_kw accept", &r) == KIRA_NFT_ERR_SYNTAX);
    return 0;
}

static int test_chain_verdicts_and_counters(void) {
    kira_nft_chain_t chain;
    uint32_t h_est = 0u, h_https = 0u, h_wg = 0u, h_range = 0u, h_icmp = 0u, h_ssh_rej = 0u;
    kira_nft_eval_result_t res;
    test_log_ctx_t log_ctx;
    memset(&log_ctx, 0, sizeof(log_ctx));

    /* Default DROP inbound chain */
    kira_nft_chain_init(&chain, "input", KIRA_NFT_HOOK_INPUT, 0, KIRA_NFT_POLICY_DROP);
    kira_nft_chain_set_log_callback(&chain, test_log_callback, &log_ctx);

    CHECK(kira_nft_rule_add_text(&chain, "ct state established accept", &h_est) == KIRA_NFT_OK);
    CHECK(kira_nft_rule_add_text(&chain, "tcp dport 443 saddr 10.0.0.0/8 log prefix \"HTTPS_IN\" accept", &h_https) == KIRA_NFT_OK);
    CHECK(kira_nft_rule_add_text(&chain, "udp dport 51820 accept", &h_wg) == KIRA_NFT_OK);
    CHECK(kira_nft_rule_add_text(&chain, "tcp dport 8000..8080 ct state new accept", &h_range) == KIRA_NFT_OK);
    CHECK(kira_nft_rule_add_text(&chain, "tcp dport 22 reject", &h_ssh_rej) == KIRA_NFT_OK);
    CHECK(kira_nft_rule_add_text(&chain, "icmp drop", &h_icmp) == KIRA_NFT_OK);

    /* 1. Established TCP packet -> ACCEPT via rule 1 */
    kira_nft_packet_t p1 = {
        .saddr = kira_nft_ipv4(198, 51, 100, 7),
        .daddr = kira_nft_ipv4(10, 0, 1, 5),
        .sport = 443u, .dport = 54321u,
        .proto = KIRA_NFT_PROTO_TCP,
        .ct_state = KIRA_NFT_CT_ESTABLISHED,
        .length = 1200u
    };
    CHECK(kira_nft_eval_packet(&chain, &p1, &res) == KIRA_NFT_VERDICT_ACCEPT);
    CHECK(res.matched_rule && res.rule_handle == h_est);

    /* 2. New HTTPS from 10.0.0.0/8 -> LOG_ACCEPT + callback triggered */
    kira_nft_packet_t p2 = {
        .saddr = kira_nft_ipv4(10, 24, 5, 9),
        .daddr = kira_nft_ipv4(10, 0, 1, 5),
        .sport = 51000u, .dport = 443u,
        .proto = KIRA_NFT_PROTO_TCP,
        .ct_state = KIRA_NFT_CT_NEW,
        .length = 74u
    };
    CHECK(kira_nft_eval_packet(&chain, &p2, &res) == KIRA_NFT_VERDICT_LOG_ACCEPT);
    CHECK(res.matched_rule && res.rule_handle == h_https);
    CHECK(log_ctx.count == 1u);
    CHECK(strcmp(log_ctx.last_chain, "input") == 0);
    CHECK(strcmp(log_ctx.last_prefix, "HTTPS_IN") == 0);
    CHECK(log_ctx.last_handle == h_https && log_ctx.last_len == 74u);

    /* 3. New HTTPS from outside 10.0.0.0/8 -> misses rule 2 -> hits default DROP policy */
    kira_nft_packet_t p3 = p2;
    p3.saddr = kira_nft_ipv4(203, 0, 113, 50);
    p3.length = 64u;
    CHECK(kira_nft_eval_packet(&chain, &p3, &res) == KIRA_NFT_VERDICT_DROP);
    CHECK(!res.matched_rule && res.rule_handle == 0u);

    /* 4. WireGuard UDP 51820 -> ACCEPT */
    kira_nft_packet_t p4 = {
        .saddr = kira_nft_ipv4(198, 51, 100, 99),
        .daddr = kira_nft_ipv4(10, 0, 1, 5),
        .sport = 51820u, .dport = 51820u,
        .proto = KIRA_NFT_PROTO_UDP,
        .ct_state = KIRA_NFT_CT_NEW,
        .length = 148u
    };
    CHECK(kira_nft_eval_packet(&chain, &p4, &res) == KIRA_NFT_VERDICT_ACCEPT);
    CHECK(res.matched_rule && res.rule_handle == h_wg);

    /* 5. Port range 8000..8080 boundary checks */
    kira_nft_packet_t p5 = p2;
    p5.saddr = kira_nft_ipv4(192, 168, 1, 10);
    p5.dport = 8000u;
    p5.length = 100u;
    CHECK(kira_nft_eval_packet(&chain, &p5, &res) == KIRA_NFT_VERDICT_ACCEPT);
    CHECK(res.rule_handle == h_range);

    p5.dport = 8080u;
    p5.length = 200u;
    CHECK(kira_nft_eval_packet(&chain, &p5, &res) == KIRA_NFT_VERDICT_ACCEPT);
    CHECK(res.rule_handle == h_range);

    p5.dport = 8081u;
    p5.length = 60u;
    CHECK(kira_nft_eval_packet(&chain, &p5, &res) == KIRA_NFT_VERDICT_DROP);
    CHECK(!res.matched_rule);

    /* 6. SSH TCP 22 -> REJECT */
    kira_nft_packet_t p6 = p5;
    p6.dport = 22u;
    p6.length = 60u;
    CHECK(kira_nft_eval_packet(&chain, &p6, &res) == KIRA_NFT_VERDICT_REJECT);
    CHECK(res.matched_rule && res.rule_handle == h_ssh_rej);

    /* 7. ICMP -> DROP via explicit icmp rule */
    kira_nft_packet_t p7 = {
        .saddr = kira_nft_ipv4(10, 0, 0, 2),
        .daddr = kira_nft_ipv4(10, 0, 1, 5),
        .sport = 0u, .dport = 0u,
        .proto = KIRA_NFT_PROTO_ICMP,
        .ct_state = KIRA_NFT_CT_NEW,
        .length = 84u
    };
    CHECK(kira_nft_eval_packet(&chain, &p7, &res) == KIRA_NFT_VERDICT_DROP);
    CHECK(res.matched_rule && res.rule_handle == h_icmp);

    /* Verify exact per-rule & chain counters */
    kira_nft_rule_t *r_est = kira_nft_rule_find(&chain, h_est);
    kira_nft_rule_t *r_https = kira_nft_rule_find(&chain, h_https);
    kira_nft_rule_t *r_range = kira_nft_rule_find(&chain, h_range);
    kira_nft_rule_t *r_icmp = kira_nft_rule_find(&chain, h_icmp);
    CHECK(r_est && r_est->packets == 1u && r_est->bytes == 1200u);
    CHECK(r_https && r_https->packets == 1u && r_https->bytes == 74u);
    CHECK(r_range && r_range->packets == 2u && r_range->bytes == 300u);
    CHECK(r_icmp && r_icmp->packets == 1u && r_icmp->bytes == 84u);
    CHECK(chain.policy_packets == 2u && chain.policy_bytes == (64u + 60u));
    CHECK(chain.total_packets == 9u);

    /* Rule insertion at index 0 overrides later rules */
    kira_nft_rule_t override_rule;
    uint32_t h_override = 0u;
    CHECK(kira_nft_parse_rule("icmp saddr 10.0.0.2/32 accept", &override_rule) == KIRA_NFT_OK);
    CHECK(kira_nft_rule_insert(&chain, 0u, &override_rule, &h_override) == KIRA_NFT_OK);
    CHECK(kira_nft_eval_packet(&chain, &p7, &res) == KIRA_NFT_VERDICT_ACCEPT);
    CHECK(res.matched_rule && res.rule_handle == h_override);

    /* Deleting override rule restores original ICMP DROP */
    CHECK(kira_nft_rule_delete(&chain, h_override) == KIRA_NFT_OK);
    CHECK(kira_nft_eval_packet(&chain, &p7, &res) == KIRA_NFT_VERDICT_DROP);
    CHECK(res.matched_rule && res.rule_handle == h_icmp);

    /* Counter reset */
    kira_nft_chain_reset_counters(&chain);
    CHECK(chain.total_packets == 0u && chain.policy_packets == 0u);
    CHECK(kira_nft_rule_find(&chain, h_icmp)->packets == 0u);
    return 0;
}

static int test_table_and_engine_priority(void) {
    kira_nft_engine_t engine;
    kira_nft_table_t *tbl = NULL;
    kira_nft_chain_t *ch_filter = NULL;
    kira_nft_chain_t *ch_raw = NULL;
    kira_nft_eval_result_t res;
    test_log_ctx_t log_ctx;
    memset(&log_ctx, 0, sizeof(log_ctx));

    kira_nft_engine_init(&engine);
    kira_nft_set_log_callback(&engine, test_log_callback, &log_ctx);

    CHECK(kira_nft_table_add(&engine, "inet_filter", KIRA_NFT_FAMILY_INET, &tbl) == KIRA_NFT_OK);
    CHECK(kira_nft_table_add(&engine, "inet_filter", KIRA_NFT_FAMILY_INET, NULL) == KIRA_NFT_ERR_EXISTS);

    /* Add priority 0 chain first, then priority -300 (raw) chain second to test priority sorting */
    CHECK(kira_nft_chain_add(tbl, "input_filter", KIRA_NFT_HOOK_INPUT, 0, KIRA_NFT_POLICY_DROP, &ch_filter) == KIRA_NFT_OK);
    CHECK(kira_nft_chain_add(tbl, "input_raw", KIRA_NFT_HOOK_INPUT, -300, KIRA_NFT_POLICY_ACCEPT, &ch_raw) == KIRA_NFT_OK);

    /* Raw chain blocks a known bad subnet before filter chain ever sees it */
    CHECK(kira_nft_rule_add_text(ch_raw, "saddr 203.0.113.0/24 drop", NULL) == KIRA_NFT_OK);
    /* Filter chain allows HTTPS with logging */
    CHECK(kira_nft_rule_add_text(ch_filter, "tcp dport 443 log_accept", NULL) == KIRA_NFT_OK);

    /* Bad subnet trying HTTPS -> dropped in input_raw (priority -300) */
    kira_nft_packet_t bad_pkt = {
        .saddr = kira_nft_ipv4(203, 0, 113, 77),
        .daddr = kira_nft_ipv4(10, 0, 0, 1),
        .sport = 40000u, .dport = 443u,
        .proto = KIRA_NFT_PROTO_TCP,
        .ct_state = KIRA_NFT_CT_NEW,
        .length = 64u
    };
    CHECK(kira_nft_eval_engine(&engine, KIRA_NFT_HOOK_INPUT, &bad_pkt, &res) == KIRA_NFT_VERDICT_DROP);
    CHECK(res.matched_rule && strcmp(res.chain_name, "input_raw") == 0);
    CHECK(ch_filter->total_packets == 0u);

    /* Good IP trying HTTPS -> passes input_raw, hits input_filter LOG_ACCEPT */
    kira_nft_packet_t good_pkt = bad_pkt;
    good_pkt.saddr = kira_nft_ipv4(192, 0, 2, 10);
    CHECK(kira_nft_eval_engine(&engine, KIRA_NFT_HOOK_INPUT, &good_pkt, &res) == KIRA_NFT_VERDICT_LOG_ACCEPT);
    CHECK(res.matched_rule && strcmp(res.chain_name, "input_filter") == 0);
    CHECK(log_ctx.count == 1u);

    /* Clean deletion */
    CHECK(kira_nft_chain_delete(tbl, "input_raw") == KIRA_NFT_OK);
    CHECK(kira_nft_chain_find(tbl, "input_raw") == NULL);
    CHECK(kira_nft_table_delete(&engine, "inet_filter") == KIRA_NFT_OK);
    CHECK(kira_nft_table_find(&engine, "inet_filter") == NULL);
    return 0;
}


static uint16_t test_read_u16_host(const uint8_t *p) {
    uint16_t v = 0u;
    memcpy(&v, p, sizeof(v));
    return v;
}

static uint32_t test_read_u32_host(const uint8_t *p) {
    uint32_t v = 0u;
    memcpy(&v, p, sizeof(v));
    return v;
}

static uint16_t test_read_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static int test_nl_batch_serializer(void) {
    kira_nft_engine_t engine;
    kira_nft_table_t *tbl_inet = NULL;
    kira_nft_table_t *tbl_ip = NULL;
    uint8_t buf[1024];
    size_t out_len = 0u;

    kira_nft_engine_init(&engine);

    /* NULL argument checks */
    CHECK(kira_nft_serialize_nl_batch(NULL, buf, sizeof(buf), &out_len) == KIRA_NFT_ERR_INVAL);
    CHECK(kira_nft_serialize_nl_batch(&engine, NULL, sizeof(buf), &out_len) == KIRA_NFT_ERR_INVAL);
    CHECK(kira_nft_serialize_nl_batch(&engine, buf, sizeof(buf), NULL) == KIRA_NFT_ERR_INVAL);

    /* Empty ruleset emits BATCH_BEGIN + BATCH_END (20 + 20 = 40 bytes) */
    memset(buf, 0xAA, sizeof(buf));
    CHECK(kira_nft_serialize_nl_batch(&engine, buf, sizeof(buf), &out_len) == KIRA_NFT_OK);
    CHECK(out_len == 40u);
    CHECK(test_read_u16_host(buf + 4u) == KIRA_NFT_NFNL_MSG_BATCH_BEGIN);
    CHECK(test_read_be16(buf + 18u) == KIRA_NFT_NFNL_SUBSYS_NFTABLES);
    CHECK(test_read_u16_host(buf + 20u + 4u) == KIRA_NFT_NFNL_MSG_BATCH_END);
    CHECK(test_read_u16_host(buf + 20u + 6u) == (KIRA_NFT_NLM_F_REQUEST | KIRA_NFT_NLM_F_ACK));
    CHECK((test_read_u16_host(buf + 20u + 6u) & 0x0004u) == 0x0004u);
    CHECK(test_read_be16(buf + 20u + 18u) == KIRA_NFT_NFNL_SUBSYS_NFTABLES);

    /* Populate 2 tables and 3 chains with varied name lengths to test 4-byte NLA alignment & zero padding */
    CHECK(kira_nft_table_add(&engine, "inet_fw", KIRA_NFT_FAMILY_INET, &tbl_inet) == KIRA_NFT_OK);
    CHECK(kira_nft_table_add(&engine, "nat", KIRA_NFT_FAMILY_IP, &tbl_ip) == KIRA_NFT_OK);
    CHECK(kira_nft_chain_add(tbl_inet, "input", KIRA_NFT_HOOK_INPUT, 0, KIRA_NFT_POLICY_DROP, NULL) == KIRA_NFT_OK);
    CHECK(kira_nft_chain_add(tbl_inet, "fwd", KIRA_NFT_HOOK_FORWARD, 0, KIRA_NFT_POLICY_DROP, NULL) == KIRA_NFT_OK);
    CHECK(kira_nft_chain_add(tbl_ip, "post", KIRA_NFT_HOOK_POSTROUTING, 100, KIRA_NFT_POLICY_ACCEPT, NULL) == KIRA_NFT_OK);

    /* Fill with 0xAA sentinel to confirm all padding bytes are explicitly zeroed */
    memset(buf, 0xAA, sizeof(buf));
    CHECK(kira_nft_serialize_nl_batch(&engine, buf, sizeof(buf), &out_len) == KIRA_NFT_OK);
    CHECK(out_len > 40u && (out_len % 4u) == 0u);
    /* Canary immediately after out_len untouched */
    CHECK(buf[out_len] == 0xAAu);

    /* Walk and validate every Netlink message in the serialized batch:
     * Expected order: BATCH_BEGIN, NEWTABLE(inet_fw), NEWTABLE(nat),
     *                 NEWCHAIN(inet_fw, input), NEWCHAIN(inet_fw, fwd), NEWCHAIN(nat, post),
     *                 BATCH_END  => 7 messages total. */
    size_t offset = 0u;
    uint32_t msg_idx = 0u;
    int table_msgs = 0;
    int chain_msgs = 0;
    uint16_t first_type = 0u;
    uint16_t last_type = 0u;

    while (offset < out_len) {
        CHECK(offset + KIRA_NFT_NLMSG_HDRLEN + KIRA_NFT_NFGENMSG_LEN <= out_len);
        uint32_t nlmsg_len   = test_read_u32_host(buf + offset + 0u);
        uint16_t nlmsg_type  = test_read_u16_host(buf + offset + 4u);
        uint16_t nlmsg_flags = test_read_u16_host(buf + offset + 6u);
        uint32_t nlmsg_seq   = test_read_u32_host(buf + offset + 8u);
        uint32_t nlmsg_pid   = test_read_u32_host(buf + offset + 12u);
        uint8_t  nf_family   = buf[offset + 16u];
        uint8_t  nf_version  = buf[offset + 17u];
        uint16_t nf_res_id   = test_read_be16(buf + offset + 18u);

        CHECK(nlmsg_len >= KIRA_NFT_NLMSG_HDRLEN + KIRA_NFT_NFGENMSG_LEN);
        CHECK((nlmsg_len % 4u) == 0u);
        CHECK(offset + nlmsg_len <= out_len);
        CHECK(nlmsg_seq == msg_idx + 1u);
        CHECK(nlmsg_pid == 0u);
        CHECK(nf_version == KIRA_NFT_NFNETLINK_V0);

        if (msg_idx == 0u) {
            first_type = nlmsg_type;
            CHECK(nlmsg_type == KIRA_NFT_NFNL_MSG_BATCH_BEGIN);
            CHECK(nlmsg_flags == KIRA_NFT_NLM_F_REQUEST);
            CHECK(nf_family == KIRA_NFT_NFPROTO_UNSPEC);
            CHECK(nf_res_id == KIRA_NFT_NFNL_SUBSYS_NFTABLES);
            CHECK(nlmsg_len == KIRA_NFT_NLMSG_HDRLEN + KIRA_NFT_NFGENMSG_LEN);
        } else if (nlmsg_type == KIRA_NFT_MSG_NEWTABLE) {
            CHECK(nlmsg_flags == (KIRA_NFT_NLM_F_REQUEST | KIRA_NFT_NLM_F_CREATE));
            CHECK(nf_res_id == 0u);
            size_t attr_off = offset + KIRA_NFT_NLMSG_HDRLEN + KIRA_NFT_NFGENMSG_LEN;
            uint16_t nla_len  = test_read_u16_host(buf + attr_off + 0u);
            uint16_t nla_type = test_read_u16_host(buf + attr_off + 2u);
            size_t aligned    = KIRA_NFT_NL_ALIGN(nla_len);
            CHECK(nla_type == KIRA_NFT_NFTA_TABLE_NAME);
            CHECK(attr_off + aligned == offset + nlmsg_len);
            /* Verify zeroed NLA padding bytes */
            for (size_t k = nla_len; k < aligned; k++) {
                CHECK(buf[attr_off + k] == 0u);
            }
            const char *tname = (const char *)(buf + attr_off + KIRA_NFT_NLA_HDRLEN);
            if (table_msgs == 0) {
                CHECK(nf_family == KIRA_NFT_NFPROTO_INET);
                CHECK(strcmp(tname, "inet_fw") == 0);
            } else {
                CHECK(nf_family == KIRA_NFT_NFPROTO_IPV4);
                CHECK(strcmp(tname, "nat") == 0);
            }
            table_msgs++;
        } else if (nlmsg_type == KIRA_NFT_MSG_NEWCHAIN) {
            CHECK(nlmsg_flags == (KIRA_NFT_NLM_F_REQUEST | KIRA_NFT_NLM_F_CREATE));
            CHECK(nf_res_id == 0u);
            size_t attr_off = offset + KIRA_NFT_NLMSG_HDRLEN + KIRA_NFT_NFGENMSG_LEN;
            /* Attribute 1: NFTA_CHAIN_TABLE */
            uint16_t len1  = test_read_u16_host(buf + attr_off + 0u);
            uint16_t type1 = test_read_u16_host(buf + attr_off + 2u);
            size_t al1     = KIRA_NFT_NL_ALIGN(len1);
            CHECK(type1 == KIRA_NFT_NFTA_CHAIN_TABLE);
            for (size_t k = len1; k < al1; k++) {
                CHECK(buf[attr_off + k] == 0u);
            }
            const char *tname = (const char *)(buf + attr_off + KIRA_NFT_NLA_HDRLEN);

            /* Attribute 2: NFTA_CHAIN_NAME */
            size_t attr2_off = attr_off + al1;
            uint16_t len2  = test_read_u16_host(buf + attr2_off + 0u);
            uint16_t type2 = test_read_u16_host(buf + attr2_off + 2u);
            size_t al2     = KIRA_NFT_NL_ALIGN(len2);
            CHECK(type2 == KIRA_NFT_NFTA_CHAIN_NAME);
            CHECK(attr2_off + al2 == offset + nlmsg_len);
            for (size_t k = len2; k < al2; k++) {
                CHECK(buf[attr2_off + k] == 0u);
            }
            const char *cname = (const char *)(buf + attr2_off + KIRA_NFT_NLA_HDRLEN);

            if (chain_msgs == 0) {
                CHECK(nf_family == KIRA_NFT_NFPROTO_INET);
                CHECK(strcmp(tname, "inet_fw") == 0 && strcmp(cname, "input") == 0);
            } else if (chain_msgs == 1) {
                CHECK(nf_family == KIRA_NFT_NFPROTO_INET);
                CHECK(strcmp(tname, "inet_fw") == 0 && strcmp(cname, "fwd") == 0);
            } else {
                CHECK(nf_family == KIRA_NFT_NFPROTO_IPV4);
                CHECK(strcmp(tname, "nat") == 0 && strcmp(cname, "post") == 0);
            }
            chain_msgs++;
        } else if (nlmsg_type == KIRA_NFT_NFNL_MSG_BATCH_END) {
            CHECK(nlmsg_flags == (KIRA_NFT_NLM_F_REQUEST | KIRA_NFT_NLM_F_ACK));
            CHECK((nlmsg_flags & KIRA_NFT_NLM_F_ACK) == 0x0004u);
            CHECK(nf_family == KIRA_NFT_NFPROTO_UNSPEC);
            CHECK(nf_res_id == KIRA_NFT_NFNL_SUBSYS_NFTABLES);
            CHECK(nlmsg_len == KIRA_NFT_NLMSG_HDRLEN + KIRA_NFT_NFGENMSG_LEN);
        } else {
            CHECK(0 && "unexpected netlink message type");
        }

        last_type = nlmsg_type;
        offset += KIRA_NFT_NL_ALIGN(nlmsg_len);
        msg_idx++;
    }

    CHECK(offset == out_len);
    CHECK(msg_idx == 7u);
    CHECK(first_type == KIRA_NFT_NFNL_MSG_BATCH_BEGIN);
    CHECK(last_type == KIRA_NFT_NFNL_MSG_BATCH_END);
    CHECK(table_msgs == 2);
    CHECK(chain_msgs == 3);

    /* Buffer-too-small tests: must return KIRA_NFT_ERR_BUF_SMALL without writing out of bounds */
    size_t exact_len = out_len;
    size_t small_caps[5] = { 0u, 1u, 19u, 20u, exact_len - 1u };
    for (size_t c = 0u; c < 5u; c++) {
        uint8_t guarded[512];
        size_t cap = small_caps[c];
        size_t written = 999u;
        CHECK(cap < sizeof(guarded));
        memset(guarded, 0xCC, sizeof(guarded));
        CHECK(kira_nft_serialize_nl_batch(&engine, guarded, cap, &written) == KIRA_NFT_ERR_BUF_SMALL);
        CHECK(written == 0u);
        for (size_t b = cap; b < sizeof(guarded); b++) {
            CHECK(guarded[b] == 0xCCu);
        }
    }

    /* Exact capacity succeeds and does not overwrite sentinel byte at guarded[exact_len] */
    {
        uint8_t guarded[512];
        size_t written = 0u;
        CHECK(exact_len < sizeof(guarded));
        memset(guarded, 0xCC, sizeof(guarded));
        CHECK(kira_nft_serialize_nl_batch(&engine, guarded, exact_len, &written) == KIRA_NFT_OK);
        CHECK(written == exact_len);
        for (size_t b = exact_len; b < sizeof(guarded); b++) {
            CHECK(guarded[b] == 0xCCu);
        }
    }

    return 0;
}

static int test_capsule_egress_builder(void) {
    kira_nft_capsule_egress_t cfg;
    char out[1024];
    char out2[1024];
    int n, n2;

    /* Valid cgroup paths */
    CHECK(kira_nft_validate_cgroup_path("kira-capsules/app1") == KIRA_NFT_OK);
    CHECK(kira_nft_validate_cgroup_path("/kira-capsules/app1") == KIRA_NFT_OK);
    CHECK(kira_nft_validate_cgroup_path("kira-capsules/agent_01-prod.scope") == KIRA_NFT_OK);
    CHECK(kira_nft_validate_cgroup_path("/kira-capsules/team.a/cap_9") == KIRA_NFT_OK);

    /* Invalid prefixes, traversal, and injection attempts */
    CHECK(kira_nft_validate_cgroup_path(NULL) == KIRA_NFT_ERR_INVAL);
    CHECK(kira_nft_validate_cgroup_path("") == KIRA_NFT_ERR_INVAL);
    CHECK(kira_nft_validate_cgroup_path("kira-capsules/") == KIRA_NFT_ERR_INVAL);
    CHECK(kira_nft_validate_cgroup_path("/kira-capsules/") == KIRA_NFT_ERR_INVAL);
    CHECK(kira_nft_validate_cgroup_path("system.slice/app1") == KIRA_NFT_ERR_INVAL);
    CHECK(kira_nft_validate_cgroup_path("/system.slice/app1") == KIRA_NFT_ERR_INVAL);
    CHECK(kira_nft_validate_cgroup_path("kira-capsules2/app1") == KIRA_NFT_ERR_INVAL);
    CHECK(kira_nft_validate_cgroup_path("kira-capsules/../root") == KIRA_NFT_ERR_INVAL);
    CHECK(kira_nft_validate_cgroup_path("kira-capsules/a..b") == KIRA_NFT_ERR_INVAL);
    CHECK(kira_nft_validate_cgroup_path("kira-capsules/.") == KIRA_NFT_ERR_INVAL);
    CHECK(kira_nft_validate_cgroup_path("kira-capsules/./app1") == KIRA_NFT_ERR_INVAL);
    CHECK(kira_nft_validate_cgroup_path("kira-capsules/app1/") == KIRA_NFT_ERR_INVAL);
    CHECK(kira_nft_validate_cgroup_path("kira-capsules//app1") == KIRA_NFT_ERR_INVAL);
    CHECK(kira_nft_validate_cgroup_path("kira-capsules/app1; accept") == KIRA_NFT_ERR_INVAL);
    CHECK(kira_nft_validate_cgroup_path("kira-capsules/app1\naccept") == KIRA_NFT_ERR_INVAL);
    CHECK(kira_nft_validate_cgroup_path("kira-capsules/app1{accept}") == KIRA_NFT_ERR_INVAL);
    CHECK(kira_nft_validate_cgroup_path("kira-capsules/app1}") == KIRA_NFT_ERR_INVAL);
    CHECK(kira_nft_validate_cgroup_path("kira-capsules/app1\" accept") == KIRA_NFT_ERR_INVAL);
    CHECK(kira_nft_validate_cgroup_path("kira-capsules/app1' accept") == KIRA_NFT_ERR_INVAL);
    CHECK(kira_nft_validate_cgroup_path("kira-capsules/app 1") == KIRA_NFT_ERR_INVAL);
    CHECK(kira_nft_validate_cgroup_path("kira-capsules/app\t1") == KIRA_NFT_ERR_INVAL);

    /* Overlong path (>= 128 bytes) rejected */
    {
        char overlong[140];
        memset(overlong, 'a', sizeof(overlong) - 1u);
        memcpy(overlong, "kira-capsules/", 14u);
        overlong[128] = '\0';
        CHECK(kira_nft_validate_cgroup_path(overlong) == KIRA_NFT_ERR_INVAL);
    }

    /* Private-CIDR blocking + deterministic port sorting/deduplication + default-deny */
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.cgroup_path, sizeof(cfg.cgroup_path), "%s", "kira-capsules/web-agent");
    cfg.allowed_tcp_ports[0] = 443u;
    cfg.allowed_tcp_ports[1] = 80u;
    cfg.allowed_tcp_ports[2] = 443u;
    cfg.port_count = 3u;
    cfg.block_private_cidrs = 1u;

    n = kira_nft_format_capsule_egress(&cfg, out, sizeof(out));
    CHECK(n > 0);
    CHECK((size_t)n == strlen(out));
    CHECK(strstr(out, "socket cgroupv2 level 2 \"kira-capsules/web-agent\"") != NULL);
    CHECK(strstr(out, "10.0.0.0/8") != NULL);
    CHECK(strstr(out, "127.0.0.0/8") != NULL);
    CHECK(strstr(out, "169.254.0.0/16") != NULL);
    CHECK(strstr(out, "172.16.0.0/12") != NULL);
    CHECK(strstr(out, "192.168.0.0/16") != NULL);
    CHECK(strstr(out, "::1") != NULL);
    CHECK(strstr(out, "fc00::/7") != NULL);
    CHECK(strstr(out, "tcp dport { 80, 443 } accept\n") != NULL);
    CHECK(strstr(out, "socket cgroupv2 level 2 \"kira-capsules/web-agent\" drop\n") != NULL);

    /* Ordering invariant: private CIDR blocks precede TCP allow, which precedes default drop */
    {
        const char *p_v4priv = strstr(out, "169.254.0.0/16");
        const char *p_v6priv = strstr(out, "fc00::/7");
        const char *p_allow  = strstr(out, "tcp dport { 80, 443 } accept\n");
        const char *p_deny   = strstr(out, "socket cgroupv2 level 2 \"kira-capsules/web-agent\" drop\n");
        CHECK(p_v4priv != NULL && p_v6priv != NULL && p_allow != NULL && p_deny != NULL);
        CHECK(p_v4priv < p_allow && p_v6priv < p_allow && p_allow < p_deny);
    }

    /* Leading '/' normalizes identically for deterministic output */
    snprintf(cfg.cgroup_path, sizeof(cfg.cgroup_path), "%s", "/kira-capsules/web-agent");
    n2 = kira_nft_format_capsule_egress(&cfg, out2, sizeof(out2));
    CHECK(n2 == n);
    CHECK(strcmp(out, out2) == 0);

    /* Private-CIDR blocking disabled + single allowed port */
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.cgroup_path, sizeof(cfg.cgroup_path), "%s", "kira-capsules/lan-sync");
    cfg.allowed_tcp_ports[0] = 8443u;
    cfg.port_count = 1u;
    cfg.block_private_cidrs = 0u;
    n = kira_nft_format_capsule_egress(&cfg, out, sizeof(out));
    CHECK(n > 0 && (size_t)n == strlen(out));
    CHECK(strstr(out, "10.0.0.0/8") == NULL);
    CHECK(strstr(out, "169.254.0.0/16") == NULL);
    CHECK(strstr(out, "::1") == NULL);
    CHECK(strstr(out, "fc00::/7") == NULL);
    CHECK(strstr(out, "tcp dport 8443 accept\n") != NULL);
    CHECK(strstr(out, "socket cgroupv2 level 2 \"kira-capsules/lan-sync\" drop\n") != NULL);

    /* Zero allowed ports: pure default-deny */
    cfg.port_count = 0u;
    cfg.block_private_cidrs = 1u;
    n = kira_nft_format_capsule_egress(&cfg, out, sizeof(out));
    CHECK(n > 0 && (size_t)n == strlen(out));
    CHECK(strstr(out, "accept") == NULL);
    CHECK(strstr(out, "169.254.0.0/16") != NULL);
    CHECK(strstr(out, "socket cgroupv2 level 2 \"kira-capsules/lan-sync\" drop\n") != NULL);

    /* Reject invalid inputs: NULLs, zero port, port_count > 16, injection path, unterminated path */
    CHECK(kira_nft_format_capsule_egress(NULL, out, sizeof(out)) == -1);
    CHECK(kira_nft_format_capsule_egress(&cfg, NULL, sizeof(out)) == -1);
    CHECK(kira_nft_format_capsule_egress(&cfg, out, 0u) == -1);

    cfg.allowed_tcp_ports[0] = 443u;
    cfg.allowed_tcp_ports[1] = 0u;
    cfg.port_count = 2u;
    CHECK(kira_nft_format_capsule_egress(&cfg, out, sizeof(out)) == -1);
    CHECK(out[0] == '\0');

    cfg.allowed_tcp_ports[1] = 80u;
    cfg.port_count = KIRA_NFT_CAPSULE_MAX_PORTS + 1u;
    CHECK(kira_nft_format_capsule_egress(&cfg, out, sizeof(out)) == -1);

    cfg.port_count = 1u;
    snprintf(cfg.cgroup_path, sizeof(cfg.cgroup_path), "%s", "kira-capsules/bad;accept");
    CHECK(kira_nft_format_capsule_egress(&cfg, out, sizeof(out)) == -1);

    memset(cfg.cgroup_path, 'x', sizeof(cfg.cgroup_path));
    memcpy(cfg.cgroup_path, "kira-capsules/", 14u);
    CHECK(kira_nft_format_capsule_egress(&cfg, out, sizeof(out)) == -1);

    /* Truncation & exact-capacity guard tests */
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.cgroup_path, sizeof(cfg.cgroup_path), "%s", "kira-capsules/trunc-test");
    cfg.allowed_tcp_ports[0] = 443u;
    cfg.port_count = 1u;
    cfg.block_private_cidrs = 1u;
    int exact = kira_nft_format_capsule_egress(&cfg, out, sizeof(out));
    CHECK(exact > 0);

    {
        size_t small_caps[5] = { 1u, 16u, 64u, (size_t)exact - 1u, (size_t)exact };
        for (size_t c = 0u; c < 5u; c++) {
            char guarded[1024];
            size_t cap = small_caps[c];
            CHECK(cap < sizeof(guarded));
            memset(guarded, 0xCC, sizeof(guarded));
            CHECK(kira_nft_format_capsule_egress(&cfg, guarded, cap) == -1);
            CHECK(guarded[0] == '\0');
            for (size_t b = cap; b < sizeof(guarded); b++) {
                CHECK((unsigned char)guarded[b] == 0xCCu);
            }
        }

        /* Exact capacity (exact + 1 for NUL) succeeds without touching sentinel */
        char guarded[1024];
        size_t fit_cap = (size_t)exact + 1u;
        memset(guarded, 0xCC, sizeof(guarded));
        CHECK(kira_nft_format_capsule_egress(&cfg, guarded, fit_cap) == exact);
        CHECK(strcmp(guarded, out) == 0);
        for (size_t b = fit_cap; b < sizeof(guarded); b++) {
            CHECK((unsigned char)guarded[b] == 0xCCu);
        }
    }

    return 0;
}

int main(void) {
    if (test_ipv4_and_cidr() != 0) return 1;
    if (test_rule_parser_and_compiler() != 0) return 1;
    if (test_chain_verdicts_and_counters() != 0) return 1;
    if (test_table_and_engine_priority() != 0) return 1;
    if (test_nl_batch_serializer() != 0) return 1;
    if (test_capsule_egress_builder() != 0) return 1;

    printf("PASS: test_nftables (%d checks, 0 failures)\n", g_checks);
    return 0;
}
