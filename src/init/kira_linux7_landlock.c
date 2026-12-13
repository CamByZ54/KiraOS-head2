#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kira_linux7_landlock.h"

#include <errno.h>
#include <stddef.h>
#include <string.h>

#ifdef __linux__
#include <fcntl.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

/*
 * Support direct inclusion of this .c file from strict-C11 unit tests where
 * <stdint.h> may have already been parsed before _GNU_SOURCE took effect.
 */
#if defined(__GLIBC__) && !defined(__USE_MISC)
extern long int syscall(long int number, ...);
#endif

#ifndef O_CLOEXEC
#define O_CLOEXEC  02000000
#endif
#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0400000
#endif
#ifndef O_PATH
#define O_PATH     010000000
#endif
#ifndef PR_SET_NO_NEW_PRIVS
#define PR_SET_NO_NEW_PRIVS 38
#endif

#ifndef SYS_landlock_create_ruleset
#define SYS_landlock_create_ruleset 444
#endif
#ifndef SYS_landlock_add_rule
#define SYS_landlock_add_rule 445
#endif
#ifndef SYS_landlock_restrict_self
#define SYS_landlock_restrict_self 446
#endif
#endif /* __linux__ */

/* Self-contained Linux 6.12-7.0 Landlock ABI v1-v8 UAPI constants */
#ifndef LANDLOCK_CREATE_RULESET_VERSION
#define LANDLOCK_CREATE_RULESET_VERSION (1U << 0)
#endif

#ifndef LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET
#define LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET (1ULL << 0)
#endif
#ifndef LANDLOCK_SCOPE_SIGNAL
#define LANDLOCK_SCOPE_SIGNAL (1ULL << 1)
#endif

#ifndef LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON
#define LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON (1U << 0)
#endif
#ifndef LANDLOCK_RESTRICT_SELF_TSYNC
#define LANDLOCK_RESTRICT_SELF_TSYNC (1U << 3)
#endif

#define KIRA_LL_UAPI_RULE_PATH_BENEATH 1U
#define KIRA_LL_UAPI_RULE_NET_PORT     2U

/* Linux Landlock FS access rights (ABI v1-v5) */
#define KIRA_LL_UAPI_FS_EXECUTE     (1ULL << 0)
#define KIRA_LL_UAPI_FS_WRITE_FILE  (1ULL << 1)
#define KIRA_LL_UAPI_FS_READ_FILE   (1ULL << 2)
#define KIRA_LL_UAPI_FS_READ_DIR    (1ULL << 3)
#define KIRA_LL_UAPI_FS_REMOVE_DIR  (1ULL << 4)
#define KIRA_LL_UAPI_FS_REMOVE_FILE (1ULL << 5)
#define KIRA_LL_UAPI_FS_MAKE_CHAR   (1ULL << 6)
#define KIRA_LL_UAPI_FS_MAKE_DIR    (1ULL << 7)
#define KIRA_LL_UAPI_FS_MAKE_REG    (1ULL << 8)
#define KIRA_LL_UAPI_FS_MAKE_SOCK   (1ULL << 9)
#define KIRA_LL_UAPI_FS_MAKE_FIFO   (1ULL << 10)
#define KIRA_LL_UAPI_FS_MAKE_BLOCK  (1ULL << 11)
#define KIRA_LL_UAPI_FS_MAKE_SYM    (1ULL << 12)
#define KIRA_LL_UAPI_FS_REFER       (1ULL << 13)
#define KIRA_LL_UAPI_FS_TRUNCATE    (1ULL << 14)
#define KIRA_LL_UAPI_FS_IOCTL_DEV   (1ULL << 15)

#define KIRA_LL_UAPI_FS_READ_SET \
    (KIRA_LL_UAPI_FS_READ_FILE | KIRA_LL_UAPI_FS_READ_DIR)
#define KIRA_LL_UAPI_FS_WRITE_SET \
    (KIRA_LL_UAPI_FS_WRITE_FILE | KIRA_LL_UAPI_FS_REMOVE_DIR | \
     KIRA_LL_UAPI_FS_REMOVE_FILE | KIRA_LL_UAPI_FS_MAKE_CHAR | \
     KIRA_LL_UAPI_FS_MAKE_DIR | KIRA_LL_UAPI_FS_MAKE_REG | \
     KIRA_LL_UAPI_FS_MAKE_SOCK | KIRA_LL_UAPI_FS_MAKE_FIFO | \
     KIRA_LL_UAPI_FS_MAKE_BLOCK | KIRA_LL_UAPI_FS_MAKE_SYM | \
     KIRA_LL_UAPI_FS_TRUNCATE)

/* Linux Landlock network access rights (ABI v4+) */
#define KIRA_LL_UAPI_NET_BIND_TCP    (1ULL << 0)
#define KIRA_LL_UAPI_NET_CONNECT_TCP (1ULL << 1)

/* Self-contained UAPI structs matching Linux 6.12-7.0 ABI layout */
typedef struct kira_ll_uapi_ruleset_attr {
    uint64_t handled_access_fs;
    uint64_t handled_access_net;
    uint64_t scoped;
} kira_ll_uapi_ruleset_attr_t;

typedef struct __attribute__((packed)) kira_ll_uapi_path_beneath_attr {
    uint64_t allowed_access;
    int32_t  parent_fd;
} kira_ll_uapi_path_beneath_attr_t;

typedef struct kira_ll_uapi_net_port_attr {
    uint64_t allowed_access;
    uint64_t port;
} kira_ll_uapi_net_port_attr_t;

_Static_assert(sizeof(kira_ll_uapi_ruleset_attr_t) == 24U,
               "kira_ll_uapi_ruleset_attr_t must be 24 bytes");
_Static_assert(sizeof(kira_ll_uapi_path_beneath_attr_t) == 12U,
               "kira_ll_uapi_path_beneath_attr_t must be 12 bytes");
_Static_assert(sizeof(kira_ll_uapi_net_port_attr_t) == 16U,
               "kira_ll_uapi_net_port_attr_t must be 16 bytes");
_Static_assert(sizeof(kira_darwin_vfs_ctx_t) <= 4096U,
               "kira_darwin_vfs_ctx_t must fit within 4096 bytes");

static size_t kira_ll7_bounded_strlen(const char *s, size_t max_len) {
    size_t n = 0U;
    while (n < max_len && s[n] != '\0') {
        n++;
    }
    return n;
}

static bool kira_ll7_has_parent_traversal(const char *path, size_t len) {
    size_t i = 0U;
    while (i < len) {
        size_t seg_start;
        size_t seg_len;

        while (i < len && path[i] == '/') {
            i++;
        }
        seg_start = i;
        while (i < len && path[i] != '/') {
            i++;
        }
        seg_len = i - seg_start;
        if (seg_len == 2U && path[seg_start] == '.' && path[seg_start + 1U] == '.') {
            return true;
        }
    }
    return false;
}

static bool kira_darwin_vfs_is_shared_staging_path(const char *path, size_t len) {
    size_t i = 0U;
    size_t seg_index = 0U;
    bool first_is_var = false;

    while (i < len) {
        size_t seg_start;
        size_t seg_len;

        while (i < len && path[i] == '/') {
            i++;
        }
        seg_start = i;
        while (i < len && path[i] != '/') {
            i++;
        }
        seg_len = i - seg_start;
        if (seg_len == 0U) {
            continue;
        }

        if (seg_index == 0U) {
            if (seg_len == 3U && memcmp(path + seg_start, "tmp", 3U) == 0) {
                return true;
            }
            if (seg_len == 3U && memcmp(path + seg_start, "var", 3U) == 0) {
                first_is_var = true;
            }
        } else if (seg_index == 1U && first_is_var) {
            if (seg_len == 3U && memcmp(path + seg_start, "tmp", 3U) == 0) {
                return true;
            }
        }

        if (seg_len == 9U && memcmp(path + seg_start, "Downloads", 9U) == 0) {
            return true;
        }

        seg_index++;
    }

    return false;
}

static uint64_t kira_ll7_supported_fs_mask(int abi) {
    if (abi >= 5) {
        return (1ULL << 16) - 1ULL;
    }
    if (abi >= 3) {
        return (1ULL << 15) - 1ULL;
    }
    if (abi >= 2) {
        return (1ULL << 14) - 1ULL;
    }
    return (1ULL << 13) - 1ULL;
}

static uint64_t kira_ll7_translate_fs_access(uint32_t access_mask, int abi) {
    uint64_t uapi_fs = 0ULL;

    if ((access_mask & KIRA_LL_FS_READ) != 0U) {
        uapi_fs |= KIRA_LL_UAPI_FS_READ_SET;
    }
    if ((access_mask & KIRA_LL_FS_WRITE) != 0U) {
        uapi_fs |= KIRA_LL_UAPI_FS_WRITE_SET;
    }
    if ((access_mask & KIRA_LL_FS_EXEC) != 0U) {
        uapi_fs |= KIRA_LL_UAPI_FS_EXECUTE;
    }
    if ((access_mask & KIRA_LL_FS_REFER) != 0U) {
        uapi_fs |= KIRA_LL_UAPI_FS_REFER;
    }

    return uapi_fs & kira_ll7_supported_fs_mask(abi);
}

static bool kira_ll7_is_container_fallback_errno(int err) {
    return (err == ENOSYS || err == EOPNOTSUPP || err == EPERM);
}

static int kira_ll7_finish_fallback_or_fail(int kernel_abi,
                                            int err,
                                            bool require_kernel,
                                            kira_ll7_enforce_result_t *out) {
    int pos_err = (err > 0) ? err : ENOSYS;

    if (out != NULL) {
        out->kernel_abi = kernel_abi;
        out->kernel_errno = pos_err;
        out->effective_scope = 0U;
        out->enforced = false;
        out->tsync_applied = false;
    }
    if (require_kernel) {
        return -pos_err;
    }
    if (kira_ll7_is_container_fallback_errno(pos_err)) {
        return 0;
    }
    return -pos_err;
}

int kira_ll7_ruleset_init(kira_ll7_ruleset_t *rs, uint32_t abi_version, uint32_t scope_mask) {
    if (rs == NULL) {
        return -1;
    }
    if (abi_version < KIRA_LL7_ABI_MIN || abi_version > KIRA_LL7_ABI_MAX) {
        return -2;
    }
    if ((scope_mask & ~KIRA_LL_ALL_FLAGS_MASK) != 0U) {
        return -3;
    }

    (void)memset(rs, 0, sizeof(*rs));
    rs->abi_version = abi_version;
    rs->scope_mask = scope_mask;
    rs->rule_count = 0U;
    return 0;
}

int kira_ll7_add_path_rule(kira_ll7_ruleset_t *rs, const char *path, uint32_t access_mask) {
    size_t len;

    if (rs == NULL || path == NULL) {
        return -1;
    }
    if (rs->abi_version < KIRA_LL7_ABI_MIN || rs->abi_version > KIRA_LL7_ABI_MAX) {
        return -2;
    }
    if (rs->rule_count >= KIRA_LL7_MAX_RULES) {
        return -3;
    }
    if (access_mask == 0U || (access_mask & ~KIRA_LL_ALL_FLAGS_MASK) != 0U) {
        return -4;
    }
    if (path[0] != '/') {
        return -5;
    }

    len = kira_ll7_bounded_strlen(path, KIRA_LL7_MAX_PATH_LEN);
    if (len == 0U || len >= KIRA_LL7_MAX_PATH_LEN) {
        return -6;
    }

    if (kira_ll7_has_parent_traversal(path, len)) {
        return -7;
    }

    (void)memcpy(rs->rules[rs->rule_count].path, path, len);
    rs->rules[rs->rule_count].path[len] = '\0';
    rs->rules[rs->rule_count].access_mask = access_mask;
    rs->rule_count++;
    return 0;
}

int kira_ll7_probe_kernel_abi(void) {
#ifdef __linux__
    long rc;
    int saved_errno;

    errno = 0;
    rc = syscall(SYS_landlock_create_ruleset,
                 (const void *)NULL,
                 (size_t)0U,
                 (uint32_t)LANDLOCK_CREATE_RULESET_VERSION);
    if (rc < 0) {
        saved_errno = (errno != 0) ? errno : ENOSYS;
        return -saved_errno;
    }
    if (rc == 0 || rc > 255L) {
        return -EOPNOTSUPP;
    }
    return (int)rc;
#else
    return -ENOSYS;
#endif
}

int kira_ll7_enforce_self(const kira_ll7_ruleset_t *rs,
                          const uint16_t *tcp_connect_ports, size_t connect_count,
                          const uint16_t *tcp_bind_ports, size_t bind_count,
                          bool require_kernel,
                          kira_ll7_enforce_result_t *out) {
    int probed_abi;

    if (out != NULL) {
        (void)memset(out, 0, sizeof(*out));
    }

    if (rs == NULL) {
        return -EINVAL;
    }
    if (rs->abi_version < KIRA_LL7_ABI_MIN || rs->abi_version > KIRA_LL7_ABI_MAX) {
        return -EINVAL;
    }
    if ((rs->scope_mask & ~KIRA_LL_ALL_FLAGS_MASK) != 0U) {
        return -EINVAL;
    }
    if (rs->rule_count > KIRA_LL7_MAX_RULES) {
        return -EINVAL;
    }
    if ((connect_count > 0U && tcp_connect_ports == NULL) ||
        (bind_count > 0U && tcp_bind_ports == NULL)) {
        return -EINVAL;
    }

    probed_abi = kira_ll7_probe_kernel_abi();
    if (probed_abi < 0) {
        return kira_ll7_finish_fallback_or_fail(0, -probed_abi, require_kernel, out);
    }

#ifdef __linux__
    {
        kira_ll_uapi_ruleset_attr_t attr;
        size_t attr_size;
        uint32_t effective_scope = 0U;
        uint32_t restrict_flags = 0U;
        bool want_tsync = false;
        long rs_fd;
        uint32_t i;
        size_t p;

        (void)memset(&attr, 0, sizeof(attr));

        attr.handled_access_fs = kira_ll7_translate_fs_access(rs->scope_mask, probed_abi);
        if ((attr.handled_access_fs & KIRA_LL_UAPI_FS_READ_SET) != 0ULL) {
            effective_scope |= KIRA_LL_FS_READ;
        }
        if ((attr.handled_access_fs & KIRA_LL_UAPI_FS_WRITE_SET) != 0ULL) {
            effective_scope |= KIRA_LL_FS_WRITE;
        }
        if ((attr.handled_access_fs & KIRA_LL_UAPI_FS_EXECUTE) != 0ULL) {
            effective_scope |= KIRA_LL_FS_EXEC;
        }
        if ((attr.handled_access_fs & KIRA_LL_UAPI_FS_REFER) != 0ULL) {
            effective_scope |= KIRA_LL_FS_REFER;
        }

        if (probed_abi >= 4) {
            if ((rs->scope_mask & KIRA_LL_NET_BIND_TCP) != 0U || bind_count > 0U) {
                attr.handled_access_net |= KIRA_LL_UAPI_NET_BIND_TCP;
                effective_scope |= KIRA_LL_NET_BIND_TCP;
            }
            if ((rs->scope_mask & KIRA_LL_NET_CONNECT_TCP) != 0U || connect_count > 0U) {
                attr.handled_access_net |= KIRA_LL_UAPI_NET_CONNECT_TCP;
                effective_scope |= KIRA_LL_NET_CONNECT_TCP;
            }
        }

        if (probed_abi >= 6) {
            if ((rs->scope_mask & KIRA_LL_SCOPE_ABSTRACT_UNIX) != 0U) {
                attr.scoped |= LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET;
                effective_scope |= KIRA_LL_SCOPE_ABSTRACT_UNIX;
            }
            if ((rs->scope_mask & KIRA_LL_SCOPE_SIGNAL) != 0U) {
                attr.scoped |= LANDLOCK_SCOPE_SIGNAL;
                effective_scope |= KIRA_LL_SCOPE_SIGNAL;
            }
        }

        if (probed_abi >= 6) {
            attr_size = sizeof(kira_ll_uapi_ruleset_attr_t);
        } else if (probed_abi >= 4) {
            attr_size = offsetof(kira_ll_uapi_ruleset_attr_t, scoped);
        } else {
            attr_size = offsetof(kira_ll_uapi_ruleset_attr_t, handled_access_net);
        }

        if (attr.handled_access_fs == 0ULL &&
            attr.handled_access_net == 0ULL &&
            attr.scoped == 0ULL) {
            return kira_ll7_finish_fallback_or_fail(probed_abi, EOPNOTSUPP,
                                                    require_kernel, out);
        }

        errno = 0;
        if (prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) != 0) {
            int err = (errno != 0) ? errno : EPERM;
            return kira_ll7_finish_fallback_or_fail(probed_abi, err, require_kernel, out);
        }

        errno = 0;
        rs_fd = syscall(SYS_landlock_create_ruleset, &attr, attr_size, (uint32_t)0U);
        if (rs_fd < 0) {
            int err = (errno != 0) ? errno : ENOSYS;
            return kira_ll7_finish_fallback_or_fail(probed_abi, err, require_kernel, out);
        }

        if (attr.handled_access_fs != 0ULL) {
            for (i = 0U; i < rs->rule_count; i++) {
                uint64_t allowed = kira_ll7_translate_fs_access(rs->rules[i].access_mask,
                                                                probed_abi) &
                                   attr.handled_access_fs;
                int opath_fd;
                kira_ll_uapi_path_beneath_attr_t path_attr;
                long add_rc;

                if (allowed == 0ULL) {
                    continue;
                }

                errno = 0;
                opath_fd = open(rs->rules[i].path, O_PATH | O_CLOEXEC | O_NOFOLLOW);
                if (opath_fd < 0) {
                    int err = (errno != 0) ? errno : ENOENT;
                    (void)close((int)rs_fd);
                    return kira_ll7_finish_fallback_or_fail(probed_abi, err,
                                                            require_kernel, out);
                }

                path_attr.allowed_access = allowed;
                path_attr.parent_fd = (int32_t)opath_fd;

                errno = 0;
                add_rc = syscall(SYS_landlock_add_rule,
                                 (int)rs_fd,
                                 (uint32_t)KIRA_LL_UAPI_RULE_PATH_BENEATH,
                                 &path_attr,
                                 (uint32_t)0U);
                {
                    int saved_errno = (add_rc < 0) ? ((errno != 0) ? errno : EINVAL) : 0;
                    (void)close(opath_fd);
                    if (add_rc < 0) {
                        (void)close((int)rs_fd);
                        return kira_ll7_finish_fallback_or_fail(probed_abi, saved_errno,
                                                                require_kernel, out);
                    }
                }
            }
        }

        if (probed_abi >= 4) {
            if ((attr.handled_access_net & KIRA_LL_UAPI_NET_CONNECT_TCP) != 0ULL) {
                for (p = 0U; p < connect_count; p++) {
                    kira_ll_uapi_net_port_attr_t net_attr;
                    long add_rc;

                    net_attr.allowed_access = KIRA_LL_UAPI_NET_CONNECT_TCP;
                    net_attr.port = (uint64_t)tcp_connect_ports[p];

                    errno = 0;
                    add_rc = syscall(SYS_landlock_add_rule,
                                     (int)rs_fd,
                                     (uint32_t)KIRA_LL_UAPI_RULE_NET_PORT,
                                     &net_attr,
                                     (uint32_t)0U);
                    if (add_rc < 0) {
                        int err = (errno != 0) ? errno : EINVAL;
                        (void)close((int)rs_fd);
                        return kira_ll7_finish_fallback_or_fail(probed_abi, err,
                                                                require_kernel, out);
                    }
                }
            }

            if ((attr.handled_access_net & KIRA_LL_UAPI_NET_BIND_TCP) != 0ULL) {
                for (p = 0U; p < bind_count; p++) {
                    kira_ll_uapi_net_port_attr_t net_attr;
                    long add_rc;

                    net_attr.allowed_access = KIRA_LL_UAPI_NET_BIND_TCP;
                    net_attr.port = (uint64_t)tcp_bind_ports[p];

                    errno = 0;
                    add_rc = syscall(SYS_landlock_add_rule,
                                     (int)rs_fd,
                                     (uint32_t)KIRA_LL_UAPI_RULE_NET_PORT,
                                     &net_attr,
                                     (uint32_t)0U);
                    if (add_rc < 0) {
                        int err = (errno != 0) ? errno : EINVAL;
                        (void)close((int)rs_fd);
                        return kira_ll7_finish_fallback_or_fail(probed_abi, err,
                                                                require_kernel, out);
                    }
                }
            }
        }

        if (probed_abi >= 7 && (rs->scope_mask & KIRA_LL_AUDIT_LOG) != 0U) {
            restrict_flags |= LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON;
            effective_scope |= KIRA_LL_AUDIT_LOG;
        }
        if (probed_abi >= 8 && (rs->scope_mask & KIRA_LL_RESTRICT_TSYNC) != 0U) {
            restrict_flags |= LANDLOCK_RESTRICT_SELF_TSYNC;
            want_tsync = true;
            effective_scope |= KIRA_LL_RESTRICT_TSYNC;
        }

        errno = 0;
        {
            long rc = syscall(SYS_landlock_restrict_self, (int)rs_fd, restrict_flags);
            int saved_errno = (rc < 0) ? ((errno != 0) ? errno : EPERM) : 0;
            (void)close((int)rs_fd);

            if (rc < 0) {
                return kira_ll7_finish_fallback_or_fail(probed_abi, saved_errno,
                                                        require_kernel, out);
            }
        }

        if (out != NULL) {
            out->kernel_abi = probed_abi;
            out->kernel_errno = 0;
            out->effective_scope = effective_scope;
            out->enforced = true;
            out->tsync_applied = want_tsync;
        }
        return 0;
    }
#else
    (void)tcp_connect_ports;
    (void)connect_count;
    (void)tcp_bind_ports;
    (void)bind_count;
    return kira_ll7_finish_fallback_or_fail(0, ENOSYS, require_kernel, out);
#endif
}

int kira_ll7_check_wx_mseal(uint32_t prot_flags, int require_sealed) {
    if ((prot_flags & ~KIRA_VMA_ALL_FLAGS_MASK) != 0U) {
        return -1;
    }
    if (((prot_flags & KIRA_VMA_W) != 0U) && ((prot_flags & KIRA_VMA_X) != 0U)) {
        return -2;
    }
    if ((require_sealed != 0) && ((prot_flags & KIRA_VMA_SEALED) == 0U)) {
        return -3;
    }
    return 0;
}

int kira_ll7_clamp_scx_slice_us(uint32_t requested_us, uint32_t *out_clamped_us) {
    if (out_clamped_us == NULL) {
        return -1;
    }
    if (requested_us == 0U) {
        return -2;
    }
    if (requested_us < KIRA_SCX_SLICE_MIN_US) {
        *out_clamped_us = KIRA_SCX_SLICE_MIN_US;
    } else if (requested_us > KIRA_SCX_SLICE_MAX_US) {
        *out_clamped_us = KIRA_SCX_SLICE_MAX_US;
    } else {
        *out_clamped_us = requested_us;
    }
    return 0;
}

int kira_ll7_pidfd_guard_verify(int pidfd,
                                int32_t expected_pid,
                                uint64_t expected_start_ticks,
                                int32_t observed_pid,
                                uint64_t observed_start_ticks) {
    if (pidfd < 0) {
        return -1;
    }
    if (expected_pid <= 0 || observed_pid <= 0) {
        return -2;
    }
    if (expected_start_ticks == 0U || observed_start_ticks == 0U) {
        return -3;
    }
    if (expected_pid != observed_pid || expected_start_ticks != observed_start_ticks) {
        return -4;
    }
    return 0;
}

int kira_darwin_vfs_init(kira_darwin_vfs_ctx_t *ctx,
                         uint32_t kernel_ll_abi,
                         bool no_new_privs_set) {
    if (ctx == NULL) {
        return -1;
    }

    (void)memset(ctx, 0, sizeof(*ctx));

    if (kernel_ll_abi < KIRA_DARWIN_VFS_ABI_MIN || kernel_ll_abi > KIRA_DARWIN_VFS_ABI_MAX) {
        return -2;
    }
    if (!no_new_privs_set) {
        return -3;
    }

    ctx->kernel_ll_abi = kernel_ll_abi;
    ctx->active_flags = KIRA_LL_SCOPE_ABSTRACT_UNIX | KIRA_LL_SCOPE_SIGNAL;
    if (kernel_ll_abi >= 7U) {
        ctx->active_flags |= KIRA_LL_AUDIT_LOG;
        ctx->audit_enabled = true;
    }
    if (kernel_ll_abi >= 8U) {
        ctx->active_flags |= KIRA_LL_RESTRICT_TSYNC;
        ctx->tsync_enabled = true;
    }
    ctx->no_new_privs_set = true;
    ctx->initialized = 1U;
    return 0;
}

int kira_darwin_vfs_add_sbpl_rule(kira_darwin_vfs_ctx_t *ctx,
                                  int opath_fd,
                                  const char *path,
                                  uint32_t access_mask,
                                  bool is_symlink) {
    size_t len;
    uint32_t effective_mask;

    if (ctx == NULL || path == NULL) {
        return -1;
    }
    if (ctx->initialized == 0U ||
        ctx->kernel_ll_abi < KIRA_DARWIN_VFS_ABI_MIN ||
        ctx->kernel_ll_abi > KIRA_DARWIN_VFS_ABI_MAX ||
        !ctx->no_new_privs_set) {
        return -2;
    }
    if (opath_fd < 0) {
        return -3;
    }
    if (is_symlink) {
        return -4;
    }
    if (access_mask == 0U || (access_mask & ~KIRA_LL_ALL_FLAGS_MASK) != 0U) {
        return -5;
    }
    if (path[0] != '/') {
        return -6;
    }

    len = kira_ll7_bounded_strlen(path, KIRA_DARWIN_VFS_MAX_PATH_LEN);
    if (len == 0U || len >= KIRA_DARWIN_VFS_MAX_PATH_LEN) {
        return -7;
    }
    if (kira_ll7_has_parent_traversal(path, len)) {
        return -8;
    }

    if (((access_mask & KIRA_LL_FS_WRITE) != 0U) &&
        ((access_mask & KIRA_LL_FS_EXEC) != 0U) &&
        kira_darwin_vfs_is_shared_staging_path(path, len)) {
        return -9;
    }

    if (ctx->rule_count >= KIRA_DARWIN_VFS_MAX_RULES) {
        return -10;
    }

    effective_mask = access_mask;
    if ((effective_mask & KIRA_LL_FS_WRITE) != 0U) {
        effective_mask &= ~(KIRA_LL_FS_EXEC | KIRA_LL_FS_REFER);
    }

    ctx->rules[ctx->rule_count].opath_fd = (int32_t)opath_fd;
    ctx->rules[ctx->rule_count].access_mask = effective_mask;
    (void)memcpy(ctx->rules[ctx->rule_count].path, path, len);
    ctx->rules[ctx->rule_count].path[len] = '\0';
    ctx->rule_count++;
    return 0;
}

int kira_darwin_vfs_stage_bundle(kira_darwin_vfs_ctx_t *ctx,
                                 uint32_t mount_flags,
                                 uint32_t tmpfs_mb,
                                 bool has_security_taint) {
    if (ctx == NULL) {
        return -1;
    }
    if (ctx->initialized == 0U || !ctx->no_new_privs_set) {
        return -2;
    }
    if ((mount_flags & ~KIRA_VFS_MNT_ALL_FLAGS_MASK) != 0U) {
        return -3;
    }
    if ((mount_flags & KIRA_VFS_MNT_REQUIRED_MASK) != KIRA_VFS_MNT_REQUIRED_MASK) {
        return -4;
    }
    if (tmpfs_mb == 0U || tmpfs_mb > KIRA_DARWIN_VFS_TMPFS_MAX_MB) {
        return -5;
    }
    if (!has_security_taint) {
        return -6;
    }

    ctx->mount_flags = mount_flags;
    ctx->tmpfs_mb = tmpfs_mb;
    ctx->security_taint_present = true;
    ctx->bundle_staged = true;
    return 0;
}

int kira_darwin_vfs_quarantine_exec_gate(const kira_darwin_vfs_ctx_t *ctx,
                                         int event_fd,
                                         int sealed_memfd,
                                         uint32_t memfd_seals,
                                         bool taint_verified) {
    if (ctx == NULL) {
        return -1;
    }
    if (ctx->initialized == 0U || !ctx->no_new_privs_set) {
        return -2;
    }
    if (event_fd < 0) {
        return -3;
    }
    if (sealed_memfd < 0) {
        return -4;
    }
    if ((memfd_seals & KIRA_MEMFD_SEAL_REQUIRED_MASK) != KIRA_MEMFD_SEAL_REQUIRED_MASK) {
        return -5;
    }
    if (!taint_verified) {
        return -6;
    }
    return 0;
}

int kira_linux7_landlock_selftest(void) {
    kira_ll7_ruleset_t rs;
    kira_ll7_enforce_result_t res;
    uint32_t clamped = 0U;
    uint32_t idx;
    int probed_abi;

    /* 1. ABI v1-v8 init and fail-closed version checks */
    if (kira_ll7_ruleset_init(&rs, 0U, KIRA_LL_SCOPE_SIGNAL) >= 0) {
        return -1;
    }
    if (kira_ll7_ruleset_init(&rs, KIRA_LL7_ABI_MAX + 1U, KIRA_LL_SCOPE_SIGNAL) >= 0) {
        return -2;
    }
    if (kira_ll7_ruleset_init(&rs, 6U, KIRA_LL_SCOPE_ABSTRACT_UNIX | KIRA_LL_SCOPE_SIGNAL) != 0) {
        return -3;
    }

    /* 2. Path rules, relative-path rejection, ".." traversal rejection, and capacity cap */
    if (kira_ll7_add_path_rule(&rs, "/etc/kiraos", KIRA_LL_FS_READ) != 0) {
        return -4;
    }
    if (kira_ll7_add_path_rule(&rs, "etc/kiraos", KIRA_LL_FS_READ) >= 0) {
        return -5;
    }
    if (kira_ll7_add_path_rule(&rs, "/etc/../shadow", KIRA_LL_FS_READ) >= 0) {
        return -6;
    }
    if (kira_ll7_add_path_rule(&rs, "/var/lib/..", KIRA_LL_FS_WRITE) >= 0) {
        return -7;
    }
    for (idx = 1U; idx < KIRA_LL7_MAX_RULES; idx++) {
        if (kira_ll7_add_path_rule(&rs, "/run/kiraos", KIRA_LL_FS_READ | KIRA_LL_FS_WRITE) != 0) {
            return -8;
        }
    }
    if (kira_ll7_add_path_rule(&rs, "/tmp/overflow", KIRA_LL_FS_READ) >= 0) {
        return -9;
    }

    /* 3. W^X and mseal verification */
    if (kira_ll7_check_wx_mseal(KIRA_VMA_R | KIRA_VMA_X | KIRA_VMA_SEALED, 1) != 0) {
        return -10;
    }
    if (kira_ll7_check_wx_mseal(KIRA_VMA_R | KIRA_VMA_W | KIRA_VMA_X | KIRA_VMA_SEALED, 1) >= 0) {
        return -11;
    }
    if (kira_ll7_check_wx_mseal(KIRA_VMA_R | KIRA_VMA_X, 1) >= 0) {
        return -12;
    }
    if (kira_ll7_check_wx_mseal(KIRA_VMA_R | KIRA_VMA_W, 0) != 0) {
        return -13;
    }

    /* 4. sched_ext watchdog slice clamping */
    if (kira_ll7_clamp_scx_slice_us(0U, &clamped) >= 0) {
        return -14;
    }
    if (kira_ll7_clamp_scx_slice_us(100U, &clamped) != 0 || clamped != KIRA_SCX_SLICE_MIN_US) {
        return -15;
    }
    if (kira_ll7_clamp_scx_slice_us(4000U, &clamped) != 0 || clamped != 4000U) {
        return -16;
    }
    if (kira_ll7_clamp_scx_slice_us(50000U, &clamped) != 0 || clamped != KIRA_SCX_SLICE_MAX_US) {
        return -17;
    }

    /* 5. pidfd race-free target guard */
    if (kira_ll7_pidfd_guard_verify(3, 1024, 987654ULL, 1024, 987654ULL) != 0) {
        return -18;
    }
    if (kira_ll7_pidfd_guard_verify(3, 1024, 987654ULL, 1024, 987655ULL) >= 0) {
        return -19;
    }
    if (kira_ll7_pidfd_guard_verify(-1, 1024, 987654ULL, 1024, 987654ULL) >= 0) {
        return -20;
    }

    /* 6. Live kernel ABI probe & dual-mode enforce validation */
    if (kira_ll7_enforce_self(NULL, NULL, 0U, NULL, 0U, true, &res) != -EINVAL) {
        return -21;
    }
    if (kira_ll7_enforce_self(&rs, NULL, 1U, NULL, 0U, true, &res) != -EINVAL) {
        return -22;
    }

    probed_abi = kira_ll7_probe_kernel_abi();
    if (probed_abi < 0) {
        /* Container / unsupported kernel: verify fail-closed vs fallback telemetry */
        if (kira_ll7_enforce_self(&rs, NULL, 0U, NULL, 0U, true, &res) >= 0 ||
            res.enforced || res.kernel_errno <= 0) {
            return -23;
        }
        if (kira_ll7_is_container_fallback_errno(-probed_abi)) {
            if (kira_ll7_enforce_self(&rs, NULL, 0U, NULL, 0U, false, &res) != 0 ||
                res.enforced || res.kernel_errno != -probed_abi || res.kernel_abi != 0) {
                return -24;
            }
        }
    }

    return 0;
}
