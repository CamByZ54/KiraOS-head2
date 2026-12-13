#define _POSIX_C_SOURCE 200809L

#include "kira_netlink.h"

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

#ifdef __linux__
#include <fcntl.h>
#include <unistd.h>
#endif

static void test_getlink_build(void) {
    uint8_t buf[64];
    kira_nl_msghdr_t nlh;
    kira_nl_ifinfomsg_t ifi;
    int len;

    len = kira_nl_build_getlink(buf, sizeof(buf), 42U, 1001U, 0);
    assert(len == 32);
    assert((len % 4) == 0);

    memcpy(&nlh, buf, sizeof(nlh));
    memcpy(&ifi, buf + sizeof(nlh), sizeof(ifi));
    assert(nlh.nlmsg_len == 32U);
    assert(nlh.nlmsg_type == KIRA_NL_RTM_GETLINK);
    assert(nlh.nlmsg_flags == (KIRA_NL_F_REQUEST | KIRA_NL_F_DUMP));
    assert(nlh.nlmsg_seq == 42U);
    assert(nlh.nlmsg_pid == 1001U);
    assert(ifi.ifi_family == KIRA_NL_AF_UNSPEC);
    assert(ifi.ifi_index == 0);

    /* Specific interface index should not set DUMP flag */
    len = kira_nl_build_getlink(buf, sizeof(buf), 43U, 1001U, 2);
    assert(len == 32);
    memcpy(&nlh, buf, sizeof(nlh));
    memcpy(&ifi, buf + sizeof(nlh), sizeof(ifi));
    assert(nlh.nlmsg_flags == KIRA_NL_F_REQUEST);
    assert(ifi.ifi_index == 2);

    /* Small buffer must fail safely */
    assert(kira_nl_build_getlink(buf, 16U, 1U, 0U, 0) == KIRA_NL_ERR_OVERFLOW);
}

static void test_newlink_roundtrip(void) {
    uint8_t buf[256];
    kira_nl_link_t in;
    kira_nl_link_t out;
    int len;
    int rc;

    memset(&in, 0, sizeof(in));
    in.index = 2;
    in.type = 1U; /* ARPHRD_ETHER */
    in.flags = KIRA_NL_IFF_UP | KIRA_NL_IFF_BROADCAST | KIRA_NL_IFF_RUNNING | KIRA_NL_IFF_LOWER_UP;
    in.mtu = 1500U;
    in.has_mtu = true;
    in.operstate = KIRA_NL_OPER_UP;
    in.has_operstate = true;
    memcpy(in.ifname, "eth0", 5U);
    in.mac[0] = 0x52U;
    in.mac[1] = 0x54U;
    in.mac[2] = 0x00U;
    in.mac[3] = 0x12U;
    in.mac[4] = 0x34U;
    in.mac[5] = 0x56U;
    in.has_mac = true;

    len = kira_nl_build_newlink(buf, sizeof(buf), 7U, 2048U, &in);
    assert(len > 32);
    assert((len % 4) == 0);

    rc = kira_nl_parse_link(buf, (size_t)len, &out);
    assert(rc == KIRA_NL_OK);
    assert(out.index == in.index);
    assert(out.type == in.type);
    assert(out.flags == in.flags);
    assert(out.has_mtu && out.mtu == 1500U);
    assert(out.has_operstate && out.operstate == KIRA_NL_OPER_UP);
    assert(strcmp(out.ifname, "eth0") == 0);
    assert(out.has_mac);
    assert(memcmp(out.mac, in.mac, 6U) == 0);

    /* Truncated packet safety: every shorter prefix must fail cleanly */
    for (int cut = 0; cut < len; cut++) {
        kira_nl_link_t tmp;
        rc = kira_nl_parse_link(buf, (size_t)cut, &tmp);
        assert(rc == KIRA_NL_ERR_TRUNCATED);
    }

    /* Corrupted rta_len < 4 must be rejected */
    {
        uint8_t bad[256];
        kira_nl_rtattr_t bad_rta;
        memcpy(bad, buf, (size_t)len);
        bad_rta.rta_len = 2U;
        bad_rta.rta_type = KIRA_NL_IFLA_IFNAME;
        memcpy(bad + 32U, &bad_rta, sizeof(bad_rta));
        assert(kira_nl_parse_link(bad, (size_t)len, &out) == KIRA_NL_ERR_TRUNCATED);
    }

    /* Wrong message type must be rejected */
    {
        uint8_t bad[256];
        kira_nl_msghdr_t nlh;
        memcpy(bad, buf, (size_t)len);
        memcpy(&nlh, bad, sizeof(nlh));
        nlh.nlmsg_type = KIRA_NL_RTM_NEWADDR;
        memcpy(bad, &nlh, sizeof(nlh));
        assert(kira_nl_parse_link(bad, (size_t)len, &out) == KIRA_NL_ERR_BAD_TYPE);
    }
}

static void test_newaddr_roundtrip(void) {
    uint8_t buf[256];
    kira_nl_addr_t in;
    kira_nl_addr_t out;
    int len;
    int rc;

    memset(&in, 0, sizeof(in));
    in.ifindex = 2U;
    in.family = KIRA_NL_AF_INET;
    in.prefixlen = 24U;
    in.flags = 0x80U; /* IFA_F_PERMANENT */
    in.scope = KIRA_NL_SCOPE_UNIVERSE;
    in.local[0] = 10U;
    in.local[1] = 0U;
    in.local[2] = 2U;
    in.local[3] = 15U;
    in.has_local = true;
    in.address[0] = 10U;
    in.address[1] = 0U;
    in.address[2] = 2U;
    in.address[3] = 15U;
    in.has_address = true;
    memcpy(in.label, "eth0", 5U);

    len = kira_nl_build_newaddr(buf, sizeof(buf), 9U, 2048U, &in);
    assert(len > 24);
    assert((len % 4) == 0);

    rc = kira_nl_parse_addr(buf, (size_t)len, &out);
    assert(rc == KIRA_NL_OK);
    assert(out.ifindex == 2U);
    assert(out.family == KIRA_NL_AF_INET);
    assert(out.prefixlen == 24U);
    assert(out.flags == 0x80U);
    assert(out.scope == KIRA_NL_SCOPE_UNIVERSE);
    assert(out.has_local && memcmp(out.local, in.local, 4U) == 0);
    assert(out.has_address && memcmp(out.address, in.address, 4U) == 0);
    assert(strcmp(out.label, "eth0") == 0);

    /* Truncated packet safety */
    for (int cut = 0; cut < len; cut++) {
        kira_nl_addr_t tmp;
        rc = kira_nl_parse_addr(buf, (size_t)cut, &tmp);
        assert(rc == KIRA_NL_ERR_TRUNCATED);
    }

    /* Invalid prefixlen > 32 rejected at build */
    in.prefixlen = 33U;
    assert(kira_nl_build_newaddr(buf, sizeof(buf), 10U, 0U, &in) == KIRA_NL_ERR_INVALID);
}

static void test_genl_parse_family_resp(void) {
    uint8_t buf[128];
    kira_nl_msghdr_t nlh;
    kira_nl_genlmsghdr_t genlh;
    kira_nl_rtattr_t attr_name;
    kira_nl_rtattr_t attr_id;
    const char fam_name[] = "wireguard";
    uint16_t fam_id_in = 0x0027U;
    uint16_t fam_id_out = 0U;
    size_t offset = 0U;
    size_t name_raw = sizeof(kira_nl_rtattr_t) + sizeof(fam_name);
    size_t name_aligned = KIRA_NL_ALIGN(name_raw);
    size_t id_raw = sizeof(kira_nl_rtattr_t) + sizeof(uint16_t);
    size_t id_aligned = KIRA_NL_ALIGN(id_raw);
    size_t total;
    int rc;

    memset(buf, 0, sizeof(buf));
    offset = sizeof(nlh) + sizeof(genlh);

    /* CTRL_ATTR_FAMILY_NAME followed by CTRL_ATTR_FAMILY_ID */
    attr_name.rta_len = (uint16_t)name_raw;
    attr_name.rta_type = (uint16_t)KIRA_NL_CTRL_ATTR_FAMILY_NAME;
    memcpy(buf + offset, &attr_name, sizeof(attr_name));
    memcpy(buf + offset + sizeof(attr_name), fam_name, sizeof(fam_name));
    offset += name_aligned;

    attr_id.rta_len = (uint16_t)id_raw;
    attr_id.rta_type = (uint16_t)KIRA_NL_CTRL_ATTR_FAMILY_ID;
    memcpy(buf + offset, &attr_id, sizeof(attr_id));
    memcpy(buf + offset + sizeof(attr_id), &fam_id_in, sizeof(fam_id_in));
    offset += id_aligned;
    total = offset;

    memset(&nlh, 0, sizeof(nlh));
    nlh.nlmsg_len = (uint32_t)total;
    nlh.nlmsg_type = (uint16_t)KIRA_NL_GENL_ID_CTRL;
    nlh.nlmsg_flags = 0U;
    nlh.nlmsg_seq = 1U;
    nlh.nlmsg_pid = 1234U;
    memcpy(buf, &nlh, sizeof(nlh));

    memset(&genlh, 0, sizeof(genlh));
    genlh.cmd = (uint8_t)KIRA_NL_CTRL_CMD_NEWFAMILY;
    genlh.version = 2U;
    memcpy(buf + sizeof(nlh), &genlh, sizeof(genlh));

    /* Valid response must parse cleanly */
    rc = kira_nl_genl_parse_family_resp(buf, total, &fam_id_out);
    assert(rc == 0);
    assert(fam_id_out == 0x0027U);

    /* NULL arguments rejected */
    assert(kira_nl_genl_parse_family_resp(NULL, total, &fam_id_out) == -EINVAL);
    assert(kira_nl_genl_parse_family_resp(buf, total, NULL) == -EINVAL);

    /* Every truncated prefix must fail cleanly */
    for (size_t cut = 0U; cut < total; cut++) {
        uint16_t tmp_id = 0U;
        rc = kira_nl_genl_parse_family_resp(buf, cut, &tmp_id);
        assert(rc == -EBADMSG);
    }

    /* Corrupted nlattr length (< 4) rejected */
    {
        uint8_t bad[128];
        kira_nl_rtattr_t bad_attr;
        memcpy(bad, buf, total);
        bad_attr.rta_len = 2U;
        bad_attr.rta_type = (uint16_t)KIRA_NL_CTRL_ATTR_FAMILY_NAME;
        memcpy(bad + sizeof(nlh) + sizeof(genlh), &bad_attr, sizeof(bad_attr));
        assert(kira_nl_genl_parse_family_resp(bad, total, &fam_id_out) == -EBADMSG);
    }

    /* Wrong CTRL_ATTR_FAMILY_ID payload size (4 bytes instead of 2) rejected */
    {
        uint8_t bad[128];
        kira_nl_rtattr_t bad_id;
        size_t id_off = sizeof(nlh) + sizeof(genlh) + name_aligned;
        memcpy(bad, buf, total);
        bad_id.rta_len = (uint16_t)(sizeof(kira_nl_rtattr_t) + 4U);
        bad_id.rta_type = (uint16_t)KIRA_NL_CTRL_ATTR_FAMILY_ID;
        memcpy(bad + id_off, &bad_id, sizeof(bad_id));
        assert(kira_nl_genl_parse_family_resp(bad, total, &fam_id_out) == -EBADMSG);
    }

    /* NLMSG_ERROR (-ENOENT) propagated cleanly */
    {
        uint8_t err_buf[sizeof(kira_nl_msghdr_t) + sizeof(kira_nl_msgerr_t)];
        kira_nl_msghdr_t err_nlh;
        kira_nl_msgerr_t err_body;
        memset(err_buf, 0, sizeof(err_buf));
        memset(&err_nlh, 0, sizeof(err_nlh));
        err_nlh.nlmsg_len = (uint32_t)sizeof(err_buf);
        err_nlh.nlmsg_type = (uint16_t)KIRA_NL_MSG_ERROR;
        memset(&err_body, 0, sizeof(err_body));
        err_body.error = -ENOENT;
        memcpy(err_buf, &err_nlh, sizeof(err_nlh));
        memcpy(err_buf + sizeof(err_nlh), &err_body, sizeof(err_body));
        assert(kira_nl_genl_parse_family_resp(err_buf, sizeof(err_buf), &fam_id_out) == -ENOENT);
    }
}

static void test_genl_resolve_family_graceful(void) {
    uint16_t fam_id = 0U;
    int rc;

    /* Invalid inputs rejected immediately */
    assert(kira_nl_genl_resolve_family(NULL, &fam_id) == -EINVAL);
    assert(kira_nl_genl_resolve_family("", &fam_id) == -EINVAL);
    assert(kira_nl_genl_resolve_family("nlctrl", NULL) == -EINVAL);
    assert(kira_nl_genl_resolve_family("this_family_name_is_too_long", &fam_id) == -EINVAL);

    /* Live kernel lookup of "nlctrl" (always family 16 if GENL permitted) or clean negative errno */
    rc = kira_nl_genl_resolve_family("nlctrl", &fam_id);
    if (rc == 0) {
        assert(fam_id == KIRA_NL_GENL_ID_CTRL);
    } else {
        int err = -rc;
        assert(err > 0 && err < 4096);
    }

    /* Non-existent family must return clean negative errno (e.g. -ENOENT, -EPERM, -EACCES) */
    rc = kira_nl_genl_resolve_family("kira_nonexist", &fam_id);
    assert(rc < 0);
    assert((-rc) > 0 && (-rc) < 4096);
}

static void test_nft_commit_validation(void) {
    uint8_t buf[64];
    kira_nl_msghdr_t nlh;
    uint32_t acks = 99U;
    int rc;

    /* NULL / empty / undersized batch rejected with -EINVAL */
    assert(kira_nl_nft_commit(NULL, 16U, &acks) == -EINVAL);
    assert(acks == 0U);
    assert(kira_nl_nft_commit(buf, 0U, &acks) == -EINVAL);
    assert(kira_nl_nft_commit(buf, sizeof(kira_nl_msghdr_t) - 1U, &acks) == -EINVAL);

    /* Unaligned nlmsg_len (18 bytes) rejected with -EINVAL */
    memset(buf, 0, sizeof(buf));
    memset(&nlh, 0, sizeof(nlh));
    nlh.nlmsg_len = 18U;
    nlh.nlmsg_type = 0x0010U;
    nlh.nlmsg_flags = (uint16_t)(KIRA_NL_F_REQUEST | KIRA_NL_F_ACK);
    memcpy(buf, &nlh, sizeof(nlh));
    assert(kira_nl_nft_commit(buf, 20U, &acks) == -EINVAL);

    /* nlmsg_len smaller than header size (8 bytes) rejected with -EINVAL */
    nlh.nlmsg_len = 8U;
    memcpy(buf, &nlh, sizeof(nlh));
    assert(kira_nl_nft_commit(buf, 16U, &acks) == -EINVAL);

    /* Truncated batch: nlmsg_len (32) exceeds batch_len (24) rejected with -EINVAL */
    nlh.nlmsg_len = 32U;
    memcpy(buf, &nlh, sizeof(nlh));
    assert(kira_nl_nft_commit(buf, 24U, &acks) == -EINVAL);

    /* Trailing partial header after a valid 16-byte message rejected with -EINVAL */
    nlh.nlmsg_len = 16U;
    memcpy(buf, &nlh, sizeof(nlh));
    assert(kira_nl_nft_commit(buf, 20U, &acks) == -EINVAL);

    /* Well-framed minimal batch: must either succeed or return a clean negative errno (never crash) */
    memset(buf, 0, sizeof(buf));
    nlh.nlmsg_len = 20U;
    nlh.nlmsg_type = 0x0010U; /* NFNL_MSG_BATCH_BEGIN */
    nlh.nlmsg_flags = (uint16_t)(KIRA_NL_F_REQUEST | KIRA_NL_F_ACK);
    nlh.nlmsg_seq = 1U;
    nlh.nlmsg_pid = 0U;
    memcpy(buf, &nlh, sizeof(nlh));
    rc = kira_nl_nft_commit(buf, 20U, &acks);
    if (rc < 0) {
        int err = -rc;
        assert(err > 0 && err < 4096);
    }
}

#ifdef __linux__
static int count_open_fds(void) {
    int count = 0;
    for (int fd = 0; fd < 1024; fd++) {
        if (fcntl(fd, F_GETFD) >= 0) {
            count++;
        }
    }
    return count;
}
#endif

static int test_probe_host_links_no_fd_leak(kira_nl_link_t *host_links, size_t max_links) {
#ifdef __linux__
    int fds_before = count_open_fds();
    int probe_fd_before = dup(0);
    if (probe_fd_before >= 0) {
        close(probe_fd_before);
    }
#endif
    int first_rc = 0;

    /* Probe repeatedly (both populated and count-only paths) to catch any FD leak */
    for (int iter = 0; iter < 8; iter++) {
        int rc;
        if (iter == 0) {
            memset(host_links, 0, max_links * sizeof(*host_links));
            rc = kira_nl_probe_host_links(host_links, max_links);
            first_rc = rc;
        } else if ((iter % 2) == 1) {
            rc = kira_nl_probe_host_links(NULL, 0U);
        } else {
            kira_nl_link_t scratch[8];
            memset(scratch, 0, sizeof(scratch));
            rc = kira_nl_probe_host_links(scratch, 8U);
        }

        if (rc > 0) {
            if (iter == 0) {
                size_t inspect = ((size_t)rc < max_links) ? (size_t)rc : max_links;
                for (size_t i = 0; i < inspect; i++) {
                    assert(host_links[i].index > 0);
                }
            }
        } else if (rc < 0) {
            /* Must be a valid negated errno (e.g. -EACCES, -EPERM, -EAFNOSUPPORT, -ENOSYS) */
            int err = -rc;
            assert(err > 0 && err < 4096);
        }
    }

#ifdef __linux__
    int fds_after = count_open_fds();
    assert(fds_after == fds_before);
    if (probe_fd_before >= 0) {
        int probe_fd_after = dup(0);
        assert(probe_fd_after == probe_fd_before);
        close(probe_fd_after);
    }
#endif

    return first_rc;
}

int main(void) {
    kira_nl_link_t host_links[32];
    int n_links;

    test_getlink_build();
    test_newlink_roundtrip();
    test_newaddr_roundtrip();
    test_genl_parse_family_resp();
    test_genl_resolve_family_graceful();
    test_nft_commit_validation();

    /* Live kernel probe: verifies clean operation/errno handling and zero FD leaks */
    memset(host_links, 0, sizeof(host_links));
    n_links = test_probe_host_links_no_fd_leak(host_links, 32U);
    if (n_links > 0) {
        printf("PASS: test_netlink (roundtrip RTM_NEWLINK/RTM_NEWADDR, GENL family resolver, nft commit validation, truncation safety, no-fd-leak, host_links=%d, first=%s)\n",
               n_links, host_links[0].ifname[0] ? host_links[0].ifname : "unnamed");
    } else {
        printf("PASS: test_netlink (roundtrip RTM_NEWLINK/RTM_NEWADDR, GENL family resolver, nft commit validation, truncation safety, no-fd-leak, host_probe=%d)\n",
               n_links);
    }

    return 0;
}
