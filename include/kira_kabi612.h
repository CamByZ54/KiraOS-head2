#ifndef KIRA_KABI612_H
#define KIRA_KABI612_H
#include <linux/filter.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifndef KIRA_MADV_GUARD_INSTALL
#define KIRA_MADV_GUARD_INSTALL 102
#endif

#ifndef KIRA_MADV_GUARD_REMOVE
#define KIRA_MADV_GUARD_REMOVE 103
#endif

#ifndef KIRA_PIDFD_INFO_EXIT
#define KIRA_PIDFD_INFO_EXIT (1ULL << 3)
#endif

#ifndef KIRA_PIDFD_INFO_COREDUMP
#define KIRA_PIDFD_INFO_COREDUMP (1ULL << 4)
#endif

#ifndef KIRA_KABI_CRASH_RING_SLOTS
#define KIRA_KABI_CRASH_RING_SLOTS 64U
#endif

typedef struct {
    bool has_mseal;
    bool has_pidfd_get_info;
    bool has_memfd_secret;
    bool has_cet_shstk;
    bool has_madv_guard;
    bool blocks_uring_blind_reg; /* CVE-2026-99802 io_uring_register(fd=-1) filter ready */
    uint32_t bpf_insn_count;
} kira_kabi_caps_t;

typedef struct {
    bool setup_r_disabled;
    uint32_t allowed_ops_mask;
    uint32_t max_entries;
} kira_uring_restrict_policy_t;

typedef struct {
    uint64_t mono_ns;
    uint64_t cgroupid;
    uint32_t pid;
    uint32_t uid;
    int32_t  exit_code;
    uint32_t coredump_mask;
    char     comm[32];
} kira_kabi_crash_rec_t;

_Static_assert(sizeof(kira_kabi_crash_rec_t) == 64U,
               "kira_kabi_crash_rec_t must be exactly 64 bytes");

typedef struct {
    uint32_t head;
    uint32_t count;
    kira_kabi_crash_rec_t slots[KIRA_KABI_CRASH_RING_SLOTS];
} kira_kabi_crash_ring_t;

int    kira_kabi_probe_caps(kira_kabi_caps_t *out);
int    kira_kabi_lock_shstk(bool *out_locked);
int    kira_kabi_seal_ro_page(void *page_aligned_addr, size_t len, bool *out_msealed);
int    kira_kabi_guard_install(void *page_aligned_addr, size_t len, bool *used_madv_guard);
int    kira_kabi_guard_remove(void *page_aligned_addr, size_t len, bool used_madv_guard);
int    kira_kabi_peer_pid_from_sock(int sockfd, pid_t *out_pid, uid_t *out_uid);
int    kira_kabi_build_uring_cve_filter(void *out_insns, size_t max_insns, size_t *out_count);
int    kira_kabi_attach_uring_cve_filter(void);
size_t kira_kabi_build_uring_enosys_filter(struct sock_filter *out, size_t max_insns);
int    kira_kabi_validate_uring_restrictions(const kira_uring_restrict_policy_t *pol);
int    kira_kabi_close_inherited_fds(unsigned int first_fd);
int    kira_kabi_format_json(const kira_kabi_caps_t *c, char *buf, size_t cap);
int    kira_kabi_pidfd_record_exit(kira_kabi_crash_ring_t *ring, int pidfd,
                                   const char *comm, uint64_t mono_ns);
int    kira_kabi_w29_selftest(void);

typedef struct {
    bool arch_aarch64;
    bool mte_supported;
    bool mte_sync_enabled;
    int prctl_errno;
    char policy[32];
} kira_mte_status_t;

int    kira_kabi_enable_mte_sync(kira_mte_status_t *out);
int    kira_kabi_mte_selftest(void);
int    kira_kabi_selftest(void);
typedef enum {
    KIRA_MDWE_NONE = 0,
    KIRA_MDWE_SELF_ONLY = 1,
    KIRA_MDWE_INHERIT = 2
} kira_mdwe_mode_t;

int    kira_kabi_mdwe_harden_self(bool no_inherit, kira_mdwe_mode_t *out_mode);
int    kira_kabi_pidfd_reap_safe(int pidfd, kira_kabi_crash_ring_t *ring,
                                 const char *comm, int32_t *out_status);
int    kira_kabi612_w30_selftest(void);
#endif
