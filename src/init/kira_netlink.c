#define _POSIX_C_SOURCE 200809L

#include "kira_netlink.h"

#include <errno.h>
#include <limits.h>
#include <string.h>

#ifdef __linux__
#include <fcntl.h>
#include <linux/netlink.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef NETLINK_NETFILTER
#define NETLINK_NETFILTER 12
#endif
#ifndef NETLINK_GENERIC
#define NETLINK_GENERIC 16
#endif
#endif

/* Compile-time ABI size assertions for wire-format headers */
_Static_assert(sizeof(kira_nl_msghdr_t) == 16U, "nlmsghdr must be 16 bytes");
_Static_assert(sizeof(kira_nl_genlmsghdr_t) == 4U, "genlmsghdr must be 4 bytes");
_Static_assert(sizeof(kira_nl_ifinfomsg_t) == 16U, "ifinfomsg must be 16 bytes");
_Static_assert(sizeof(kira_nl_ifaddrmsg_t) == 8U, "ifaddrmsg must be 8 bytes");
_Static_assert(sizeof(kira_nl_rtattr_t) == 4U, "rtattr must be 4 bytes");

/* Append a 4-byte aligned rtattr TLV to buf at *offset. */
static int kira_nl_append_rta(uint8_t *buf, size_t cap, size_t *offset,
                              uint16_t type, const void *payload,
                              size_t payload_len) {
    size_t raw_len;
    size_t aligned_len;
    kira_nl_rtattr_t rta;

    if (buf == NULL || offset == NULL) {
        return KIRA_NL_ERR_INVALID;
    }
    if (payload_len > 0U && payload == NULL) {
        return KIRA_NL_ERR_INVALID;
    }
    if (payload_len > (size_t)UINT16_MAX - sizeof(kira_nl_rtattr_t)) {
        return KIRA_NL_ERR_OVERFLOW;
    }

    raw_len = sizeof(kira_nl_rtattr_t) + payload_len;
    aligned_len = KIRA_NL_ALIGN(raw_len);
    if (*offset > cap || aligned_len > cap - *offset) {
        return KIRA_NL_ERR_OVERFLOW;
    }

    rta.rta_len = (uint16_t)raw_len;
    rta.rta_type = type;

    memcpy(buf + *offset, &rta, sizeof(rta));
    if (payload_len > 0U) {
        memcpy(buf + *offset + sizeof(rta), payload, payload_len);
    }
    if (aligned_len > raw_len) {
        memset(buf + *offset + raw_len, 0, aligned_len - raw_len);
    }

    *offset += aligned_len;
    return KIRA_NL_OK;
}

int kira_nl_build_getlink(uint8_t *buf, size_t cap,
                          uint32_t seq, uint32_t pid, int32_t ifindex) {
    size_t hdr_len = KIRA_NL_ALIGN(sizeof(kira_nl_msghdr_t));
    size_t msg_len = KIRA_NL_ALIGN(sizeof(kira_nl_ifinfomsg_t));
    size_t total = hdr_len + msg_len;
    kira_nl_msghdr_t nlh;
    kira_nl_ifinfomsg_t ifi;

    if (buf == NULL || ifindex < 0) {
        return KIRA_NL_ERR_INVALID;
    }
    if (total > cap || total > (size_t)INT_MAX) {
        return KIRA_NL_ERR_OVERFLOW;
    }

    memset(&nlh, 0, sizeof(nlh));
    nlh.nlmsg_len = (uint32_t)total;
    nlh.nlmsg_type = (uint16_t)KIRA_NL_RTM_GETLINK;
    nlh.nlmsg_flags = (ifindex == 0)
        ? (uint16_t)(KIRA_NL_F_REQUEST | KIRA_NL_F_DUMP)
        : (uint16_t)KIRA_NL_F_REQUEST;
    nlh.nlmsg_seq = seq;
    nlh.nlmsg_pid = pid;

    memset(&ifi, 0, sizeof(ifi));
    ifi.ifi_family = (uint8_t)KIRA_NL_AF_UNSPEC;
    ifi.ifi_index = ifindex;

    memset(buf, 0, total);
    memcpy(buf, &nlh, sizeof(nlh));
    memcpy(buf + hdr_len, &ifi, sizeof(ifi));
    return (int)total;
}

int kira_nl_build_newlink(uint8_t *buf, size_t cap,
                          uint32_t seq, uint32_t pid,
                          const kira_nl_link_t *link) {
    size_t hdr_len = KIRA_NL_ALIGN(sizeof(kira_nl_msghdr_t));
    size_t body_len = KIRA_NL_ALIGN(sizeof(kira_nl_ifinfomsg_t));
    size_t offset = hdr_len + body_len;
    kira_nl_msghdr_t nlh;
    kira_nl_ifinfomsg_t ifi;
    int rc;

    if (buf == NULL || link == NULL) {
        return KIRA_NL_ERR_INVALID;
    }
    if (offset > cap) {
        return KIRA_NL_ERR_OVERFLOW;
    }

    memset(&ifi, 0, sizeof(ifi));
    ifi.ifi_family = (uint8_t)KIRA_NL_AF_UNSPEC;
    ifi.ifi_type = link->type;
    ifi.ifi_index = link->index;
    ifi.ifi_flags = link->flags;
    ifi.ifi_change = 0xFFFFFFFFU;

    memset(buf, 0, offset);
    memcpy(buf + hdr_len, &ifi, sizeof(ifi));

    if (link->ifname[0] != '\0') {
        size_t name_len = 0U;
        while (name_len < KIRA_NL_IFNAME_MAX - 1U && link->ifname[name_len] != '\0') {
            name_len++;
        }
        /* Include NUL terminator as Linux kernel does for IFLA_IFNAME */
        char name_buf[KIRA_NL_IFNAME_MAX];
        memcpy(name_buf, link->ifname, name_len);
        name_buf[name_len] = '\0';
        rc = kira_nl_append_rta(buf, cap, &offset,
                                (uint16_t)KIRA_NL_IFLA_IFNAME,
                                name_buf, name_len + 1U);
        if (rc != KIRA_NL_OK) {
            return rc;
        }
    }

    if (link->has_mtu || link->mtu != 0U) {
        uint32_t mtu_val = link->mtu;
        rc = kira_nl_append_rta(buf, cap, &offset,
                                (uint16_t)KIRA_NL_IFLA_MTU,
                                &mtu_val, sizeof(mtu_val));
        if (rc != KIRA_NL_OK) {
            return rc;
        }
    }

    if (link->has_operstate || link->operstate != KIRA_NL_OPER_UNKNOWN) {
        uint8_t oper = link->operstate;
        rc = kira_nl_append_rta(buf, cap, &offset,
                                (uint16_t)KIRA_NL_IFLA_OPERSTATE,
                                &oper, sizeof(oper));
        if (rc != KIRA_NL_OK) {
            return rc;
        }
    }

    if (link->has_mac) {
        rc = kira_nl_append_rta(buf, cap, &offset,
                                (uint16_t)KIRA_NL_IFLA_ADDRESS,
                                link->mac, sizeof(link->mac));
        if (rc != KIRA_NL_OK) {
            return rc;
        }
    }

    if (offset > (size_t)INT_MAX) {
        return KIRA_NL_ERR_OVERFLOW;
    }

    memset(&nlh, 0, sizeof(nlh));
    nlh.nlmsg_len = (uint32_t)offset;
    nlh.nlmsg_type = (uint16_t)KIRA_NL_RTM_NEWLINK;
    nlh.nlmsg_flags = (uint16_t)KIRA_NL_F_MULTI;
    nlh.nlmsg_seq = seq;
    nlh.nlmsg_pid = pid;
    memcpy(buf, &nlh, sizeof(nlh));

    return (int)offset;
}

int kira_nl_parse_link(const uint8_t *buf, size_t len, kira_nl_link_t *out) {
    size_t hdr_len = KIRA_NL_ALIGN(sizeof(kira_nl_msghdr_t));
    size_t body_len = KIRA_NL_ALIGN(sizeof(kira_nl_ifinfomsg_t));
    size_t min_len = hdr_len + body_len;
    kira_nl_msghdr_t nlh;
    kira_nl_ifinfomsg_t ifi;
    size_t msg_len;
    size_t offset;

    if (buf == NULL || out == NULL) {
        return KIRA_NL_ERR_INVALID;
    }
    if (len < min_len) {
        return KIRA_NL_ERR_TRUNCATED;
    }

    memcpy(&nlh, buf, sizeof(nlh));
    if (nlh.nlmsg_len < min_len || (size_t)nlh.nlmsg_len > len) {
        return KIRA_NL_ERR_TRUNCATED;
    }
    if (nlh.nlmsg_type != (uint16_t)KIRA_NL_RTM_NEWLINK) {
        return KIRA_NL_ERR_BAD_TYPE;
    }

    memcpy(&ifi, buf + hdr_len, sizeof(ifi));
    memset(out, 0, sizeof(*out));
    out->index = ifi.ifi_index;
    out->type = ifi.ifi_type;
    out->flags = ifi.ifi_flags;

    msg_len = (size_t)nlh.nlmsg_len;
    offset = min_len;

    while (offset < msg_len) {
        size_t rem = msg_len - offset;
        kira_nl_rtattr_t rta;
        size_t payload_len;
        size_t step;
        uint16_t attr_type;
        const uint8_t *payload;

        if (rem < sizeof(kira_nl_rtattr_t)) {
            return KIRA_NL_ERR_TRUNCATED;
        }
        memcpy(&rta, buf + offset, sizeof(rta));
        if (rta.rta_len < sizeof(kira_nl_rtattr_t) || (size_t)rta.rta_len > rem) {
            return KIRA_NL_ERR_TRUNCATED;
        }

        payload = buf + offset + sizeof(kira_nl_rtattr_t);
        payload_len = (size_t)rta.rta_len - sizeof(kira_nl_rtattr_t);
        attr_type = (uint16_t)(rta.rta_type & KIRA_NL_RTA_TYPE_MASK);

        switch (attr_type) {
            case KIRA_NL_IFLA_IFNAME: {
                size_t copy_len = payload_len;
                if (copy_len >= KIRA_NL_IFNAME_MAX) {
                    copy_len = KIRA_NL_IFNAME_MAX - 1U;
                }
                memcpy(out->ifname, payload, copy_len);
                out->ifname[copy_len] = '\0';
                break;
            }
            case KIRA_NL_IFLA_MTU: {
                if (payload_len < sizeof(uint32_t)) {
                    return KIRA_NL_ERR_TRUNCATED;
                }
                memcpy(&out->mtu, payload, sizeof(uint32_t));
                out->has_mtu = true;
                break;
            }
            case KIRA_NL_IFLA_OPERSTATE: {
                if (payload_len < sizeof(uint8_t)) {
                    return KIRA_NL_ERR_TRUNCATED;
                }
                out->operstate = payload[0];
                out->has_operstate = true;
                break;
            }
            case KIRA_NL_IFLA_ADDRESS: {
                if (payload_len == sizeof(out->mac)) {
                    memcpy(out->mac, payload, sizeof(out->mac));
                    out->has_mac = true;
                }
                break;
            }
            default:
                /* Ignore unknown or optional IFLA attributes cleanly */
                break;
        }

        step = KIRA_NL_ALIGN(rta.rta_len);
        if (step > rem) {
            /* Final attribute may lack trailing padding in some kernels */
            offset = msg_len;
        } else {
            offset += step;
        }
    }

    return KIRA_NL_OK;
}

int kira_nl_build_newaddr(uint8_t *buf, size_t cap,
                          uint32_t seq, uint32_t pid,
                          const kira_nl_addr_t *addr) {
    size_t hdr_len = KIRA_NL_ALIGN(sizeof(kira_nl_msghdr_t));
    size_t body_len = KIRA_NL_ALIGN(sizeof(kira_nl_ifaddrmsg_t));
    size_t offset = hdr_len + body_len;
    kira_nl_msghdr_t nlh;
    kira_nl_ifaddrmsg_t ifa;
    int rc;

    if (buf == NULL || addr == NULL) {
        return KIRA_NL_ERR_INVALID;
    }
    if (addr->prefixlen > 32U) {
        return KIRA_NL_ERR_INVALID;
    }
    if (addr->family != KIRA_NL_AF_UNSPEC && addr->family != KIRA_NL_AF_INET) {
        return KIRA_NL_ERR_INVALID;
    }
    if (offset > cap) {
        return KIRA_NL_ERR_OVERFLOW;
    }

    memset(&ifa, 0, sizeof(ifa));
    ifa.ifa_family = (uint8_t)KIRA_NL_AF_INET;
    ifa.ifa_prefixlen = addr->prefixlen;
    ifa.ifa_flags = addr->flags;
    ifa.ifa_scope = addr->scope;
    ifa.ifa_index = addr->ifindex;

    memset(buf, 0, offset);
    memcpy(buf + hdr_len, &ifa, sizeof(ifa));

    if (addr->has_address) {
        rc = kira_nl_append_rta(buf, cap, &offset,
                                (uint16_t)KIRA_NL_IFA_ADDRESS,
                                addr->address, sizeof(addr->address));
        if (rc != KIRA_NL_OK) {
            return rc;
        }
    }

    if (addr->has_local) {
        rc = kira_nl_append_rta(buf, cap, &offset,
                                (uint16_t)KIRA_NL_IFA_LOCAL,
                                addr->local, sizeof(addr->local));
        if (rc != KIRA_NL_OK) {
            return rc;
        }
    }

    if (addr->label[0] != '\0') {
        size_t label_len = 0U;
        while (label_len < KIRA_NL_IFNAME_MAX - 1U && addr->label[label_len] != '\0') {
            label_len++;
        }
        char label_buf[KIRA_NL_IFNAME_MAX];
        memcpy(label_buf, addr->label, label_len);
        label_buf[label_len] = '\0';
        rc = kira_nl_append_rta(buf, cap, &offset,
                                (uint16_t)KIRA_NL_IFA_LABEL,
                                label_buf, label_len + 1U);
        if (rc != KIRA_NL_OK) {
            return rc;
        }
    }

    if (offset > (size_t)INT_MAX) {
        return KIRA_NL_ERR_OVERFLOW;
    }

    memset(&nlh, 0, sizeof(nlh));
    nlh.nlmsg_len = (uint32_t)offset;
    nlh.nlmsg_type = (uint16_t)KIRA_NL_RTM_NEWADDR;
    nlh.nlmsg_flags = (uint16_t)KIRA_NL_F_MULTI;
    nlh.nlmsg_seq = seq;
    nlh.nlmsg_pid = pid;
    memcpy(buf, &nlh, sizeof(nlh));

    return (int)offset;
}

int kira_nl_parse_addr(const uint8_t *buf, size_t len, kira_nl_addr_t *out) {
    size_t hdr_len = KIRA_NL_ALIGN(sizeof(kira_nl_msghdr_t));
    size_t body_len = KIRA_NL_ALIGN(sizeof(kira_nl_ifaddrmsg_t));
    size_t min_len = hdr_len + body_len;
    kira_nl_msghdr_t nlh;
    kira_nl_ifaddrmsg_t ifa;
    size_t msg_len;
    size_t offset;

    if (buf == NULL || out == NULL) {
        return KIRA_NL_ERR_INVALID;
    }
    if (len < min_len) {
        return KIRA_NL_ERR_TRUNCATED;
    }

    memcpy(&nlh, buf, sizeof(nlh));
    if (nlh.nlmsg_len < min_len || (size_t)nlh.nlmsg_len > len) {
        return KIRA_NL_ERR_TRUNCATED;
    }
    if (nlh.nlmsg_type != (uint16_t)KIRA_NL_RTM_NEWADDR) {
        return KIRA_NL_ERR_BAD_TYPE;
    }

    memcpy(&ifa, buf + hdr_len, sizeof(ifa));
    if (ifa.ifa_family != (uint8_t)KIRA_NL_AF_INET) {
        return KIRA_NL_ERR_BAD_TYPE;
    }
    if (ifa.ifa_prefixlen > 32U) {
        return KIRA_NL_ERR_INVALID;
    }

    memset(out, 0, sizeof(*out));
    out->ifindex = ifa.ifa_index;
    out->family = ifa.ifa_family;
    out->prefixlen = ifa.ifa_prefixlen;
    out->flags = ifa.ifa_flags;
    out->scope = ifa.ifa_scope;

    msg_len = (size_t)nlh.nlmsg_len;
    offset = min_len;

    while (offset < msg_len) {
        size_t rem = msg_len - offset;
        kira_nl_rtattr_t rta;
        size_t payload_len;
        size_t step;
        uint16_t attr_type;
        const uint8_t *payload;

        if (rem < sizeof(kira_nl_rtattr_t)) {
            return KIRA_NL_ERR_TRUNCATED;
        }
        memcpy(&rta, buf + offset, sizeof(rta));
        if (rta.rta_len < sizeof(kira_nl_rtattr_t) || (size_t)rta.rta_len > rem) {
            return KIRA_NL_ERR_TRUNCATED;
        }

        payload = buf + offset + sizeof(kira_nl_rtattr_t);
        payload_len = (size_t)rta.rta_len - sizeof(kira_nl_rtattr_t);
        attr_type = (uint16_t)(rta.rta_type & KIRA_NL_RTA_TYPE_MASK);

        switch (attr_type) {
            case KIRA_NL_IFA_LOCAL: {
                if (payload_len < sizeof(out->local)) {
                    return KIRA_NL_ERR_TRUNCATED;
                }
                memcpy(out->local, payload, sizeof(out->local));
                out->has_local = true;
                break;
            }
            case KIRA_NL_IFA_ADDRESS: {
                if (payload_len < sizeof(out->address)) {
                    return KIRA_NL_ERR_TRUNCATED;
                }
                memcpy(out->address, payload, sizeof(out->address));
                out->has_address = true;
                break;
            }
            case KIRA_NL_IFA_LABEL: {
                size_t copy_len = payload_len;
                if (copy_len >= KIRA_NL_IFNAME_MAX) {
                    copy_len = KIRA_NL_IFNAME_MAX - 1U;
                }
                memcpy(out->label, payload, copy_len);
                out->label[copy_len] = '\0';
                break;
            }
            default:
                break;
        }

        step = KIRA_NL_ALIGN(rta.rta_len);
        if (step > rem) {
            offset = msg_len;
        } else {
            offset += step;
        }
    }

    return KIRA_NL_OK;
}

int kira_nl_probe_host_links(kira_nl_link_t *out_links, size_t max_links) {
#ifndef __linux__
    (void)out_links;
    (void)max_links;
    return -ENOSYS;
#else
    int fd;
    int flags;
    struct sockaddr_nl local_addr;
    struct sockaddr_nl kernel_addr;
    uint8_t req_buf[64];
    int req_len;
    uint8_t rx_buf[16384];
    int found = 0;
    bool done = false;

    fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0) {
        return -errno;
    }

    flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        int err = errno;
        close(fd);
        return -err;
    }

    memset(&local_addr, 0, sizeof(local_addr));
    local_addr.nl_family = AF_NETLINK;
    local_addr.nl_pid = 0U; /* Let kernel assign unique port ID */
    local_addr.nl_groups = 0U;

    if (bind(fd, (struct sockaddr *)&local_addr, sizeof(local_addr)) < 0) {
        int err = errno;
        close(fd);
        return -err;
    }

    req_len = kira_nl_build_getlink(req_buf, sizeof(req_buf), 1U, 0U, 0);
    if (req_len <= 0) {
        close(fd);
        return -EINVAL;
    }

    memset(&kernel_addr, 0, sizeof(kernel_addr));
    kernel_addr.nl_family = AF_NETLINK;
    kernel_addr.nl_pid = 0U;
    kernel_addr.nl_groups = 0U;

    if (sendto(fd, req_buf, (size_t)req_len, 0,
               (struct sockaddr *)&kernel_addr, sizeof(kernel_addr)) < 0) {
        int err = errno;
        close(fd);
        return -err;
    }

    while (!done) {
        struct pollfd pfd;
        int prc;
        ssize_t nread;
        size_t offset = 0U;

        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;

        prc = poll(&pfd, 1U, 250);
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            int err = errno;
            close(fd);
            return (found > 0) ? found : -err;
        }
        if (prc == 0) {
            /* Timeout: return whatever links were already received */
            break;
        }

        nread = recv(fd, rx_buf, sizeof(rx_buf), 0);
        if (nread < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            int err = errno;
            close(fd);
            return (found > 0) ? found : -err;
        }
        if (nread == 0) {
            break;
        }

        while (offset + sizeof(kira_nl_msghdr_t) <= (size_t)nread) {
            kira_nl_msghdr_t nlh;
            size_t step;

            memcpy(&nlh, rx_buf + offset, sizeof(nlh));
            if (nlh.nlmsg_len < sizeof(kira_nl_msghdr_t) ||
                offset + (size_t)nlh.nlmsg_len > (size_t)nread) {
                done = true;
                break;
            }

            if (nlh.nlmsg_type == (uint16_t)KIRA_NL_MSG_DONE) {
                done = true;
                break;
            }
            if (nlh.nlmsg_type == (uint16_t)KIRA_NL_MSG_ERROR) {
                if ((size_t)nlh.nlmsg_len >= sizeof(kira_nl_msgerr_t)) {
                    kira_nl_msgerr_t err_msg;
                    memcpy(&err_msg, rx_buf + offset, sizeof(err_msg));
                    if (err_msg.error < 0 && found == 0) {
                        close(fd);
                        return err_msg.error;
                    }
                }
                done = true;
                break;
            }
            if (nlh.nlmsg_type == (uint16_t)KIRA_NL_RTM_NEWLINK) {
                kira_nl_link_t parsed;
                if (kira_nl_parse_link(rx_buf + offset, (size_t)nlh.nlmsg_len, &parsed) == KIRA_NL_OK) {
                    if (out_links != NULL && (size_t)found < max_links) {
                        out_links[found] = parsed;
                    }
                    found++;
                }
            }

            step = KIRA_NL_ALIGN(nlh.nlmsg_len);
            if (step == 0U || step > (size_t)nread - offset) {
                break;
            }
            offset += step;
        }
    }

    close(fd);
    return found;
#endif
}

int kira_nl_genl_parse_family_resp(const uint8_t *buf, size_t len,
                                   uint16_t *out_family_id) {
    size_t hdr_len = KIRA_NL_ALIGN(sizeof(kira_nl_msghdr_t));
    size_t genl_len = KIRA_NL_ALIGN(sizeof(kira_nl_genlmsghdr_t));
    size_t min_genl_len = hdr_len + genl_len;
    size_t offset = 0U;

    if (buf == NULL || out_family_id == NULL) {
        return -EINVAL;
    }
    if (len < sizeof(kira_nl_msghdr_t)) {
        return -EBADMSG;
    }

    while (offset < len) {
        size_t rem_buf = len - offset;
        kira_nl_msghdr_t nlh;
        size_t step;

        if (rem_buf < sizeof(kira_nl_msghdr_t)) {
            return -EBADMSG;
        }
        memcpy(&nlh, buf + offset, sizeof(nlh));
        if (nlh.nlmsg_len < sizeof(kira_nl_msghdr_t) ||
            (size_t)nlh.nlmsg_len > rem_buf) {
            return -EBADMSG;
        }

        if (nlh.nlmsg_type == (uint16_t)KIRA_NL_MSG_ERROR) {
            kira_nl_msgerr_t err_msg;
            if ((size_t)nlh.nlmsg_len < hdr_len + sizeof(kira_nl_msgerr_t)) {
                return -EBADMSG;
            }
            memcpy(&err_msg, buf + offset + hdr_len, sizeof(err_msg));
            if (err_msg.error < 0) {
                return (err_msg.error == INT32_MIN) ? -EIO : (int)err_msg.error;
            }
            if (err_msg.error > 0) {
                return -(int)err_msg.error;
            }
        } else if (nlh.nlmsg_type == (uint16_t)KIRA_NL_MSG_DONE) {
            break;
        } else if (nlh.nlmsg_type == (uint16_t)KIRA_NL_GENL_ID_CTRL) {
            size_t msg_len = (size_t)nlh.nlmsg_len;
            size_t attr_off = min_genl_len;
            uint16_t family_id = 0U;
            bool found_id = false;

            if (msg_len < min_genl_len) {
                return -EBADMSG;
            }

            while (attr_off < msg_len) {
                size_t rem_attr = msg_len - attr_off;
                kira_nl_rtattr_t nla;
                size_t payload_len;
                size_t attr_step;
                uint16_t attr_type;

                if (rem_attr < sizeof(kira_nl_rtattr_t)) {
                    return -EBADMSG;
                }
                memcpy(&nla, buf + offset + attr_off, sizeof(nla));
                if (nla.rta_len < sizeof(kira_nl_rtattr_t) ||
                    (size_t)nla.rta_len > rem_attr) {
                    return -EBADMSG;
                }

                payload_len = (size_t)nla.rta_len - sizeof(kira_nl_rtattr_t);
                attr_type = (uint16_t)(nla.rta_type & KIRA_NL_RTA_TYPE_MASK);

                if (attr_type == (uint16_t)KIRA_NL_CTRL_ATTR_FAMILY_ID) {
                    if (payload_len != sizeof(uint16_t)) {
                        return -EBADMSG;
                    }
                    memcpy(&family_id,
                           buf + offset + attr_off + sizeof(kira_nl_rtattr_t),
                           sizeof(uint16_t));
                    found_id = true;
                }

                attr_step = KIRA_NL_ALIGN(nla.rta_len);
                if (attr_step > rem_attr) {
                    attr_off = msg_len;
                } else {
                    attr_off += attr_step;
                }
            }

            if (found_id) {
                *out_family_id = family_id;
                return 0;
            }
        }

        step = KIRA_NL_ALIGN(nlh.nlmsg_len);
        if (step == 0U || step > rem_buf) {
            break;
        }
        offset += step;
    }

    return -ENOENT;
}

int kira_nl_genl_resolve_family(const char *family_name,
                                uint16_t *out_family_id) {
    size_t name_len;

    if (family_name == NULL || family_name[0] == '\0' || out_family_id == NULL) {
        return -EINVAL;
    }

    name_len = strlen(family_name);
    if (name_len >= KIRA_NL_GENL_NAME_MAX) {
        return -EINVAL;
    }

#ifndef __linux__
    (void)name_len;
    return -ENOSYS;
#else
    int fd;
    int flags;
    struct sockaddr_nl local_addr;
    struct sockaddr_nl kernel_addr;
    uint8_t req_buf[128];
    uint8_t rx_buf[4096];
    kira_nl_msghdr_t nlh;
    kira_nl_genlmsghdr_t genlh;
    size_t hdr_len = KIRA_NL_ALIGN(sizeof(kira_nl_msghdr_t));
    size_t genl_len = KIRA_NL_ALIGN(sizeof(kira_nl_genlmsghdr_t));
    size_t offset = hdr_len + genl_len;
    int rc;

    fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC);
    if (fd < 0) {
        return -errno;
    }

    flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        int err = errno;
        close(fd);
        return -err;
    }

    memset(&local_addr, 0, sizeof(local_addr));
    local_addr.nl_family = AF_NETLINK;
    local_addr.nl_pid = 0U;
    local_addr.nl_groups = 0U;

    if (bind(fd, (struct sockaddr *)&local_addr, sizeof(local_addr)) < 0) {
        int err = errno;
        close(fd);
        return -err;
    }

    memset(req_buf, 0, sizeof(req_buf));
    memset(&genlh, 0, sizeof(genlh));
    genlh.cmd = (uint8_t)KIRA_NL_CTRL_CMD_GETFAMILY;
    genlh.version = 1U;
    genlh.reserved = 0U;
    memcpy(req_buf + hdr_len, &genlh, sizeof(genlh));

    rc = kira_nl_append_rta(req_buf, sizeof(req_buf), &offset,
                            (uint16_t)KIRA_NL_CTRL_ATTR_FAMILY_NAME,
                            family_name, name_len + 1U);
    if (rc != KIRA_NL_OK) {
        close(fd);
        return -EINVAL;
    }

    memset(&nlh, 0, sizeof(nlh));
    nlh.nlmsg_len = (uint32_t)offset;
    nlh.nlmsg_type = (uint16_t)KIRA_NL_GENL_ID_CTRL;
    nlh.nlmsg_flags = (uint16_t)KIRA_NL_F_REQUEST;
    nlh.nlmsg_seq = 1U;
    nlh.nlmsg_pid = 0U;
    memcpy(req_buf, &nlh, sizeof(nlh));

    memset(&kernel_addr, 0, sizeof(kernel_addr));
    kernel_addr.nl_family = AF_NETLINK;
    kernel_addr.nl_pid = 0U;
    kernel_addr.nl_groups = 0U;

    if (sendto(fd, req_buf, offset, 0,
               (struct sockaddr *)&kernel_addr, sizeof(kernel_addr)) < 0) {
        int err = errno;
        close(fd);
        return -err;
    }

    for (int attempt = 0; attempt < 4; attempt++) {
        struct pollfd pfd;
        int prc;
        ssize_t nread;

        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;

        prc = poll(&pfd, 1U, 250);
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            int err = errno;
            close(fd);
            return -err;
        }
        if (prc == 0) {
            close(fd);
            return -ETIMEDOUT;
        }

        nread = recv(fd, rx_buf, sizeof(rx_buf), 0);
        if (nread < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            int err = errno;
            close(fd);
            return -err;
        }
        if (nread == 0) {
            close(fd);
            return -EIO;
        }

        rc = kira_nl_genl_parse_family_resp(rx_buf, (size_t)nread, out_family_id);
        close(fd);
        return rc;
    }

    close(fd);
    return -ETIMEDOUT;
#endif
}

int kira_nl_nft_commit(const uint8_t *batch_buf, size_t batch_len,
                       uint32_t *out_ack_count) {
    size_t hdr_len = KIRA_NL_ALIGN(sizeof(kira_nl_msghdr_t));
    size_t offset = 0U;
    uint32_t expected_acks = 0U;
    uint32_t msg_count = 0U;

    if (out_ack_count != NULL) {
        *out_ack_count = 0U;
    }
    if (batch_buf == NULL || batch_len < sizeof(kira_nl_msghdr_t)) {
        return -EINVAL;
    }

    /* Validate batch framing: every nlmsghdr must be 4-byte aligned and in-bounds */
    while (offset < batch_len) {
        size_t rem = batch_len - offset;
        kira_nl_msghdr_t nlh;

        if (rem < sizeof(kira_nl_msghdr_t)) {
            return -EINVAL;
        }
        memcpy(&nlh, batch_buf + offset, sizeof(nlh));
        if (nlh.nlmsg_len < sizeof(kira_nl_msghdr_t) ||
            (size_t)nlh.nlmsg_len > rem ||
            ((size_t)nlh.nlmsg_len % KIRA_NL_ALIGNTO) != 0U) {
            return -EINVAL;
        }
        if ((nlh.nlmsg_flags & KIRA_NL_F_ACK) != 0U) {
            expected_acks++;
        }
        offset += (size_t)nlh.nlmsg_len;
        msg_count++;
    }

    if (msg_count == 0U) {
        return -EINVAL;
    }

#ifndef __linux__
    (void)hdr_len;
    (void)expected_acks;
    return -ENOSYS;
#else
    int fd;
    int flags;
    struct sockaddr_nl local_addr;
    struct sockaddr_nl kernel_addr;
    uint8_t rx_buf[8192];
    uint32_t acks = 0U;

    fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_NETFILTER);
    if (fd < 0) {
        return -errno;
    }

    flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        int err = errno;
        close(fd);
        return -err;
    }

    memset(&local_addr, 0, sizeof(local_addr));
    local_addr.nl_family = AF_NETLINK;
    local_addr.nl_pid = 0U;
    local_addr.nl_groups = 0U;

    if (bind(fd, (struct sockaddr *)&local_addr, sizeof(local_addr)) < 0) {
        int err = errno;
        close(fd);
        return -err;
    }

    memset(&kernel_addr, 0, sizeof(kernel_addr));
    kernel_addr.nl_family = AF_NETLINK;
    kernel_addr.nl_pid = 0U;
    kernel_addr.nl_groups = 0U;

    if (sendto(fd, batch_buf, batch_len, 0,
               (struct sockaddr *)&kernel_addr, sizeof(kernel_addr)) < 0) {
        int err = errno;
        close(fd);
        return -err;
    }

    for (int attempt = 0; attempt < 8; attempt++) {
        struct pollfd pfd;
        int prc;
        ssize_t nread;
        size_t rx_off = 0U;
        int timeout_ms = (expected_acks > 0U) ? 250 : 100;

        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;

        prc = poll(&pfd, 1U, timeout_ms);
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            int err = errno;
            close(fd);
            return -err;
        }
        if (prc == 0) {
            if (expected_acks > 0U && acks < expected_acks) {
                close(fd);
                return -ETIMEDOUT;
            }
            break;
        }

        nread = recv(fd, rx_buf, sizeof(rx_buf), 0);
        if (nread < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            int err = errno;
            close(fd);
            return -err;
        }
        if (nread == 0) {
            break;
        }

        while (rx_off + sizeof(kira_nl_msghdr_t) <= (size_t)nread) {
            kira_nl_msghdr_t nlh;
            size_t step;

            memcpy(&nlh, rx_buf + rx_off, sizeof(nlh));
            if (nlh.nlmsg_len < sizeof(kira_nl_msghdr_t) ||
                rx_off + (size_t)nlh.nlmsg_len > (size_t)nread) {
                close(fd);
                return -EBADMSG;
            }

            if (nlh.nlmsg_type == (uint16_t)KIRA_NL_MSG_ERROR) {
                if ((size_t)nlh.nlmsg_len < hdr_len + sizeof(kira_nl_msgerr_t)) {
                    close(fd);
                    return -EBADMSG;
                }
                kira_nl_msgerr_t err_msg;
                memcpy(&err_msg, rx_buf + rx_off + hdr_len, sizeof(err_msg));
                if (err_msg.error < 0) {
                    close(fd);
                    return (err_msg.error == INT32_MIN) ? -EIO : (int)err_msg.error;
                }
                if (err_msg.error > 0) {
                    close(fd);
                    return -(int)err_msg.error;
                }
                acks++;
            } else if (nlh.nlmsg_type == (uint16_t)KIRA_NL_MSG_DONE) {
                break;
            }

            step = KIRA_NL_ALIGN(nlh.nlmsg_len);
            if (step == 0U || step > (size_t)nread - rx_off) {
                break;
            }
            rx_off += step;
        }

        if (expected_acks > 0U && acks >= expected_acks) {
            break;
        }
    }

    if (out_ack_count != NULL) {
        *out_ack_count = acks;
    }
    close(fd);
    return 0;
#endif
}
