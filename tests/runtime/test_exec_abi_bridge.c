#include "kira_exec_abi_bridge.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                 \
    do {                                                                 \
        if (cond) {                                                      \
            g_pass++;                                                    \
        } else {                                                         \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__,    \
                    (msg));                                              \
            g_fail++;                                                    \
        }                                                                \
    } while (0)

typedef struct {
    uint32_t calls;
    kira_abi_op_t last_op;
} mock_host_ctx_t;

static int64_t mock_host_handler(const kira_abi_translated_t *tx,
                                 void *ctx,
                                 kira_abi_status_t *out_status) {
    mock_host_ctx_t *m = (mock_host_ctx_t *)ctx;
    m->calls++;
    m->last_op = tx->op;
    *out_status = KIRA_ABI_OK;
    return 0x1234;
}

static void test_linux_abi(void) {
    kira_abi_bridge_t bridge;
    kira_abi_dispatch_result_t res;
    kira_abi_translated_t tx;

    CHECK(kira_abi_bridge_init(&bridge, KIRA_ABI_CAP_ALL, NULL, NULL) == KIRA_ABI_OK,
          "init linux bridge with all caps");

    /* SYS_read */
    kira_abi_guest_req_t req = {
        .ecosystem = KIRA_ABI_LINUX_X86_64,
        .syscall_nr = KIRA_LINUX_SYS_READ,
        .args = { 3ULL, 0x10000ULL, 128ULL, 0ULL, 0ULL, 0ULL },
        .timestamp_ns = 100ULL
    };
    CHECK(kira_abi_translate(&req, &tx) == KIRA_ABI_OK, "translate linux SYS_read");
    CHECK(tx.op == KIRA_ABI_OP_IO_READ && tx.required_cap == KIRA_ABI_CAP_IO,
          "linux SYS_read maps to IO_READ + CAP_IO");
    CHECK(kira_abi_dispatch(&bridge, &req, &res) == KIRA_ABI_OK, "dispatch linux SYS_read");
    CHECK(res.allowed && res.guest_return == 128, "linux SYS_read returns 128");

    /* SYS_write */
    req.syscall_nr = KIRA_LINUX_SYS_WRITE;
    req.args[0] = 1ULL;
    req.args[2] = 64ULL;
    CHECK(kira_abi_dispatch(&bridge, &req, &res) == KIRA_ABI_OK, "dispatch linux SYS_write");
    CHECK(res.allowed && res.op == KIRA_ABI_OP_IO_WRITE && res.guest_return == 64,
          "linux SYS_write returns 64");

    /* SYS_mmap (R+W allowed) */
    req.syscall_nr = KIRA_LINUX_SYS_MMAP;
    req.args[0] = 0ULL;
    req.args[1] = 8192ULL;
    req.args[2] = 0x3ULL; /* PROT_READ | PROT_WRITE */
    req.args[3] = 0x22ULL;
    CHECK(kira_abi_dispatch(&bridge, &req, &res) == KIRA_ABI_OK, "dispatch linux SYS_mmap RW");
    CHECK(res.allowed && res.op == KIRA_ABI_OP_MEM_ALLOC && res.guest_return > 0,
          "linux SYS_mmap RW returns mapped address");

    /* SYS_mprotect (R+X allowed) */
    req.syscall_nr = KIRA_LINUX_SYS_MPROTECT;
    req.args[0] = (uint64_t)res.guest_return;
    req.args[1] = 4096ULL;
    req.args[2] = 0x5ULL; /* PROT_READ | PROT_EXEC */
    CHECK(kira_abi_dispatch(&bridge, &req, &res) == KIRA_ABI_OK, "dispatch linux SYS_mprotect RX");
    CHECK(res.allowed && res.op == KIRA_ABI_OP_MEM_PROTECT && res.guest_return == 0,
          "linux SYS_mprotect RX returns 0");

    /* SYS_exit_group */
    req.syscall_nr = KIRA_LINUX_SYS_EXIT_GROUP;
    req.args[0] = 42ULL;
    CHECK(kira_abi_dispatch(&bridge, &req, &res) == KIRA_ABI_OK, "dispatch linux SYS_exit_group");
    CHECK(res.allowed && bridge.guest_exited && bridge.guest_exit_code == 42,
          "linux SYS_exit_group records exit code 42");
}

static void test_win32_abi(void) {
    kira_abi_bridge_t bridge;
    kira_abi_dispatch_result_t res;

    CHECK(kira_abi_bridge_init(&bridge, KIRA_ABI_CAP_ALL, NULL, NULL) == KIRA_ABI_OK,
          "init win32 bridge");

    /* NtWriteFile */
    kira_abi_guest_req_t req = {
        .ecosystem = KIRA_ABI_WIN32_NT,
        .syscall_nr = KIRA_NT_SYS_WRITE_FILE,
        .args = { 0x10ULL, 0x20000ULL, 256ULL, 0ULL, 0ULL, 0ULL }
    };
    CHECK(kira_abi_dispatch(&bridge, &req, &res) == KIRA_ABI_OK, "dispatch NtWriteFile");
    CHECK(res.allowed && res.op == KIRA_ABI_OP_IO_WRITE && res.guest_return == 256,
          "NtWriteFile returns 256");

    /* NtAllocateVirtualMemory (PAGE_READWRITE) */
    req.syscall_nr = KIRA_NT_SYS_ALLOCATE_VIRTUAL_MEM;
    req.args[0] = 0xFFFFFFFFFFFFFFFFULL;
    req.args[1] = 0ULL;
    req.args[2] = 4096ULL;
    req.args[3] = 0x3000ULL;
    req.args[4] = KIRA_NT_PAGE_READWRITE;
    CHECK(kira_abi_dispatch(&bridge, &req, &res) == KIRA_ABI_OK,
          "dispatch NtAllocateVirtualMemory RW");
    CHECK(res.allowed && res.op == KIRA_ABI_OP_MEM_ALLOC && res.guest_return > 0,
          "NtAllocateVirtualMemory RW returns address");

    /* NtProtectVirtualMemory (PAGE_EXECUTE_READ) */
    req.syscall_nr = KIRA_NT_SYS_PROTECT_VIRTUAL_MEM;
    req.args[0] = 0xFFFFFFFFFFFFFFFFULL;
    req.args[1] = (uint64_t)res.guest_return;
    req.args[2] = 4096ULL;
    req.args[3] = KIRA_NT_PAGE_EXECUTE_READ;
    CHECK(kira_abi_dispatch(&bridge, &req, &res) == KIRA_ABI_OK,
          "dispatch NtProtectVirtualMemory RX");
    CHECK(res.allowed && res.op == KIRA_ABI_OP_MEM_PROTECT && res.guest_return == 0,
          "NtProtectVirtualMemory RX returns 0");

    /* NtTerminateProcess */
    req.syscall_nr = KIRA_NT_SYS_TERMINATE_PROCESS;
    req.args[0] = 0xFFFFFFFFFFFFFFFFULL;
    req.args[1] = 7ULL;
    CHECK(kira_abi_dispatch(&bridge, &req, &res) == KIRA_ABI_OK,
          "dispatch NtTerminateProcess");
    CHECK(res.allowed && bridge.guest_exited && bridge.guest_exit_code == 7,
          "NtTerminateProcess records exit code 7");
}

static void test_darwin_abi(void) {
    kira_abi_bridge_t bridge;
    kira_abi_dispatch_result_t res;

    CHECK(kira_abi_bridge_init(&bridge, KIRA_ABI_CAP_ALL, NULL, NULL) == KIRA_ABI_OK,
          "init darwin bridge");

    /* 0x2000003 read */
    kira_abi_guest_req_t req = {
        .ecosystem = KIRA_ABI_DARWIN_MACOS,
        .syscall_nr = KIRA_DARWIN_SYS_READ,
        .args = { 0ULL, 0x30000ULL, 32ULL, 0ULL, 0ULL, 0ULL }
    };
    CHECK(kira_abi_dispatch(&bridge, &req, &res) == KIRA_ABI_OK, "dispatch darwin read");
    CHECK(res.allowed && res.op == KIRA_ABI_OP_IO_READ && res.guest_return == 32,
          "darwin read returns 32");

    /* 0x2000004 write */
    req.syscall_nr = KIRA_DARWIN_SYS_WRITE;
    req.args[0] = 1ULL;
    req.args[2] = 48ULL;
    CHECK(kira_abi_dispatch(&bridge, &req, &res) == KIRA_ABI_OK, "dispatch darwin write");
    CHECK(res.allowed && res.op == KIRA_ABI_OP_IO_WRITE && res.guest_return == 48,
          "darwin write returns 48");

    /* 0x20000C5 mmap (PROT_READ | PROT_WRITE) */
    req.syscall_nr = KIRA_DARWIN_SYS_MMAP;
    req.args[0] = 0ULL;
    req.args[1] = 16384ULL;
    req.args[2] = 0x3ULL;
    req.args[3] = 0x1002ULL;
    CHECK(kira_abi_dispatch(&bridge, &req, &res) == KIRA_ABI_OK, "dispatch darwin mmap RW");
    CHECK(res.allowed && res.op == KIRA_ABI_OP_MEM_ALLOC && res.guest_return > 0,
          "darwin mmap RW returns address");

    /* 0x2000001 exit */
    req.syscall_nr = KIRA_DARWIN_SYS_EXIT;
    req.args[0] = 3ULL;
    CHECK(kira_abi_dispatch(&bridge, &req, &res) == KIRA_ABI_OK, "dispatch darwin exit");
    CHECK(res.allowed && bridge.guest_exited && bridge.guest_exit_code == 3,
          "darwin exit records exit code 3");
}

static void test_android_abi(void) {
    kira_abi_bridge_t bridge;
    kira_abi_dispatch_result_t res;

    CHECK(kira_abi_bridge_init(&bridge, KIRA_ABI_CAP_ALL, NULL, NULL) == KIRA_ABI_OK,
          "init android bridge");

    /* Bionic SYS_write */
    kira_abi_guest_req_t req = {
        .ecosystem = KIRA_ABI_ANDROID_BIONIC,
        .syscall_nr = KIRA_ANDROID_SYS_WRITE,
        .args = { 1ULL, 0x40000ULL, 96ULL, 0ULL, 0ULL, 0ULL }
    };
    CHECK(kira_abi_dispatch(&bridge, &req, &res) == KIRA_ABI_OK, "dispatch android SYS_write");
    CHECK(res.allowed && res.op == KIRA_ABI_OP_IO_WRITE && res.guest_return == 96,
          "android SYS_write returns 96");

    /* Direct BINDER_WRITE_READ */
    req.syscall_nr = KIRA_ANDROID_BINDER_WRITE_READ;
    req.args[0] = 5ULL;
    req.args[1] = 0x50000ULL;
    req.args[2] = 48ULL;
    CHECK(kira_abi_dispatch(&bridge, &req, &res) == KIRA_ABI_OK,
          "dispatch android BINDER_WRITE_READ direct");
    CHECK(res.allowed && res.op == KIRA_ABI_OP_IPC_BINDER && res.guest_return == 0,
          "android BINDER_WRITE_READ direct returns 0");

    /* ioctl(fd, BINDER_WRITE_READ, ...) */
    req.syscall_nr = KIRA_ANDROID_SYS_IOCTL;
    req.args[0] = 5ULL;
    req.args[1] = KIRA_ANDROID_BINDER_WRITE_READ;
    req.args[2] = 0x50000ULL;
    req.args[3] = 48ULL;
    CHECK(kira_abi_dispatch(&bridge, &req, &res) == KIRA_ABI_OK,
          "dispatch android ioctl BINDER_WRITE_READ");
    CHECK(res.allowed && res.op == KIRA_ABI_OP_IPC_BINDER,
          "android ioctl BINDER_WRITE_READ maps to IPC_BINDER");

    /* Bionic SYS_exit_group */
    req.syscall_nr = KIRA_ANDROID_SYS_EXIT_GROUP;
    req.args[0] = 0ULL;
    CHECK(kira_abi_dispatch(&bridge, &req, &res) == KIRA_ABI_OK,
          "dispatch android SYS_exit_group");
    CHECK(res.allowed && bridge.guest_exited && bridge.guest_exit_code == 0,
          "android SYS_exit_group records exit code 0");
}

static void test_default_deny_capabilities(void) {
    kira_abi_bridge_t bridge;
    kira_abi_dispatch_result_t res;
    mock_host_ctx_t host_ctx = { 0 };

    /* Default-deny: KIRA_ABI_CAP_NONE blocks everything */
    CHECK(kira_abi_bridge_init(&bridge, KIRA_ABI_CAP_NONE, mock_host_handler, &host_ctx) ==
              KIRA_ABI_OK,
          "init default-deny bridge");

    kira_abi_guest_req_t linux_write = {
        .ecosystem = KIRA_ABI_LINUX_X86_64,
        .syscall_nr = KIRA_LINUX_SYS_WRITE,
        .args = { 1ULL, 0x1000ULL, 16ULL, 0ULL, 0ULL, 0ULL }
    };
    CHECK(kira_abi_dispatch(&bridge, &linux_write, &res) == KIRA_ABI_ERR_CAP_DENIED,
          "default-deny blocks linux SYS_write");
    CHECK(!res.allowed && res.guest_return == -EPERM,
          "cap-denied returns -EPERM");

    kira_abi_guest_req_t nt_alloc = {
        .ecosystem = KIRA_ABI_WIN32_NT,
        .syscall_nr = KIRA_NT_SYS_ALLOCATE_VIRTUAL_MEM,
        .args = { 0ULL, 0ULL, 4096ULL, 0x3000ULL, KIRA_NT_PAGE_READWRITE, 0ULL }
    };
    CHECK(kira_abi_dispatch(&bridge, &nt_alloc, &res) == KIRA_ABI_ERR_CAP_DENIED,
          "default-deny blocks NtAllocateVirtualMemory");

    kira_abi_guest_req_t darwin_exit = {
        .ecosystem = KIRA_ABI_DARWIN_MACOS,
        .syscall_nr = KIRA_DARWIN_SYS_EXIT,
        .args = { 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL }
    };
    CHECK(kira_abi_dispatch(&bridge, &darwin_exit, &res) == KIRA_ABI_ERR_CAP_DENIED,
          "default-deny blocks darwin exit");

    kira_abi_guest_req_t android_binder = {
        .ecosystem = KIRA_ABI_ANDROID_BIONIC,
        .syscall_nr = KIRA_ANDROID_BINDER_WRITE_READ,
        .args = { 3ULL, 0x2000ULL, 32ULL, 0ULL, 0ULL, 0ULL }
    };
    CHECK(kira_abi_dispatch(&bridge, &android_binder, &res) == KIRA_ABI_ERR_CAP_DENIED,
          "default-deny blocks android BINDER_WRITE_READ");

    CHECK(host_ctx.calls == 0U, "host handler never called when capability denied");
    CHECK(bridge.denied_count == 4ULL && bridge.allowed_count == 0ULL,
          "audit counters track 4 denied, 0 allowed");

    /* Partial capability: grant only KIRA_ABI_CAP_IO */
    CHECK(kira_abi_bridge_init(&bridge, KIRA_ABI_CAP_IO, mock_host_handler, &host_ctx) ==
              KIRA_ABI_OK,
          "init IO-only bridge");
    CHECK(kira_abi_dispatch(&bridge, &linux_write, &res) == KIRA_ABI_OK,
          "IO-only bridge allows linux SYS_write");
    CHECK(res.allowed && res.guest_return == 0x1234 && host_ctx.calls == 1U,
          "IO-only bridge invokes host handler");
    CHECK(kira_abi_dispatch(&bridge, &android_binder, &res) == KIRA_ABI_OK,
          "IO-only bridge allows android BINDER_WRITE_READ");
    CHECK(kira_abi_dispatch(&bridge, &nt_alloc, &res) == KIRA_ABI_ERR_CAP_DENIED,
          "IO-only bridge denies NtAllocateVirtualMemory");
    CHECK(kira_abi_dispatch(&bridge, &darwin_exit, &res) == KIRA_ABI_ERR_CAP_DENIED,
          "IO-only bridge denies darwin exit");
    CHECK(host_ctx.calls == 2U, "host handler called only for 2 allowed calls");
}

static void test_wx_enforcement(void) {
    kira_abi_bridge_t bridge;
    kira_abi_dispatch_result_t res;
    mock_host_ctx_t host_ctx = { 0 };

    CHECK(kira_abi_bridge_init(&bridge, KIRA_ABI_CAP_ALL, mock_host_handler, &host_ctx) ==
              KIRA_ABI_OK,
          "init bridge for W+X tests");

    /* Linux mprotect with PROT_READ | PROT_WRITE | PROT_EXEC (0x7) */
    kira_abi_guest_req_t linux_mprot_rwx = {
        .ecosystem = KIRA_ABI_LINUX_X86_64,
        .syscall_nr = KIRA_LINUX_SYS_MPROTECT,
        .args = { 0x100000ULL, 4096ULL, 0x7ULL, 0ULL, 0ULL, 0ULL }
    };
    CHECK(kira_abi_dispatch(&bridge, &linux_mprot_rwx, &res) == KIRA_ABI_ERR_WX_DENIED,
          "linux mprotect RWX denied");
    CHECK(!res.allowed && res.guest_return == -EACCES, "linux mprotect RWX returns -EACCES");

    /* Linux mprotect with PROT_WRITE | PROT_EXEC (0x6) */
    linux_mprot_rwx.args[2] = 0x6ULL;
    CHECK(kira_abi_dispatch(&bridge, &linux_mprot_rwx, &res) == KIRA_ABI_ERR_WX_DENIED,
          "linux mprotect WX denied");

    /* Linux mmap with PROT_WRITE | PROT_EXEC (0x6) */
    kira_abi_guest_req_t linux_mmap_wx = {
        .ecosystem = KIRA_ABI_LINUX_X86_64,
        .syscall_nr = KIRA_LINUX_SYS_MMAP,
        .args = { 0ULL, 4096ULL, 0x6ULL, 0x22ULL, 0ULL, 0ULL }
    };
    CHECK(kira_abi_dispatch(&bridge, &linux_mmap_wx, &res) == KIRA_ABI_ERR_WX_DENIED,
          "linux mmap WX denied");

    /* Win32 NtProtectVirtualMemory with PAGE_EXECUTE_READWRITE (0x40) */
    kira_abi_guest_req_t nt_prot_rwx = {
        .ecosystem = KIRA_ABI_WIN32_NT,
        .syscall_nr = KIRA_NT_SYS_PROTECT_VIRTUAL_MEM,
        .args = { 0xFFFFFFFFFFFFFFFFULL, 0x200000ULL, 4096ULL, KIRA_NT_PAGE_EXECUTE_READWRITE, 0ULL, 0ULL }
    };
    CHECK(kira_abi_dispatch(&bridge, &nt_prot_rwx, &res) == KIRA_ABI_ERR_WX_DENIED,
          "NtProtectVirtualMemory PAGE_EXECUTE_READWRITE denied");
    CHECK(!res.allowed && res.guest_return == -EACCES, "NtProtectVirtualMemory RWX returns -EACCES");

    /* Win32 NtProtectVirtualMemory with PAGE_EXECUTE_WRITECOPY | PAGE_GUARD (0x180) */
    nt_prot_rwx.args[3] = KIRA_NT_PAGE_EXECUTE_WRITECOPY | 0x100U;
    CHECK(kira_abi_dispatch(&bridge, &nt_prot_rwx, &res) == KIRA_ABI_ERR_WX_DENIED,
          "NtProtectVirtualMemory PAGE_EXECUTE_WRITECOPY|PAGE_GUARD denied");

    /* Win32 NtAllocateVirtualMemory with PAGE_EXECUTE_READWRITE */
    kira_abi_guest_req_t nt_alloc_rwx = {
        .ecosystem = KIRA_ABI_WIN32_NT,
        .syscall_nr = KIRA_NT_SYS_ALLOCATE_VIRTUAL_MEM,
        .args = { 0xFFFFFFFFFFFFFFFFULL, 0ULL, 4096ULL, 0x3000ULL, KIRA_NT_PAGE_EXECUTE_READWRITE, 0ULL }
    };
    CHECK(kira_abi_dispatch(&bridge, &nt_alloc_rwx, &res) == KIRA_ABI_ERR_WX_DENIED,
          "NtAllocateVirtualMemory PAGE_EXECUTE_READWRITE denied");

    /* Darwin mmap with PROT_READ | PROT_WRITE | PROT_EXEC */
    kira_abi_guest_req_t darwin_mmap_rwx = {
        .ecosystem = KIRA_ABI_DARWIN_MACOS,
        .syscall_nr = KIRA_DARWIN_SYS_MMAP,
        .args = { 0ULL, 4096ULL, 0x7ULL, 0x1002ULL, 0ULL, 0ULL }
    };
    CHECK(kira_abi_dispatch(&bridge, &darwin_mmap_rwx, &res) == KIRA_ABI_ERR_WX_DENIED,
          "darwin mmap RWX denied");

    CHECK(host_ctx.calls == 0U, "host handler never called on W+X violation");
    CHECK(bridge.wx_denied_count == 7ULL && bridge.denied_count == 7ULL,
          "wx_denied_count tracks all 7 W+X denials");
}

static void test_audit_ring_wraparound(void) {
    kira_abi_bridge_t bridge;
    kira_abi_dispatch_result_t res;

    CHECK(kira_abi_bridge_init(&bridge, KIRA_ABI_CAP_IO, NULL, NULL) == KIRA_ABI_OK,
          "init bridge for audit ring wrap-around");

    const uint32_t total_calls = KIRA_ABI_AUDIT_CAPACITY + 25U;
    for (uint32_t i = 0U; i < total_calls; i++) {
        kira_abi_guest_req_t req;
        memset(&req, 0, sizeof(req));
        req.timestamp_ns = 1000ULL + (uint64_t)i;

        if ((i % 3U) == 0U) {
            /* Allowed IO call */
            req.ecosystem = KIRA_ABI_LINUX_X86_64;
            req.syscall_nr = KIRA_LINUX_SYS_WRITE;
            req.args[0] = 1ULL;
            req.args[2] = (uint64_t)(i + 1U);
            CHECK(kira_abi_dispatch(&bridge, &req, &res) == KIRA_ABI_OK,
                  "ring wrap allowed write");
        } else if ((i % 3U) == 1U) {
            /* Denied MEM call (CAP_MEM not granted) */
            req.ecosystem = KIRA_ABI_DARWIN_MACOS;
            req.syscall_nr = KIRA_DARWIN_SYS_MMAP;
            req.args[1] = 4096ULL;
            req.args[2] = 0x3ULL;
            CHECK(kira_abi_dispatch(&bridge, &req, &res) == KIRA_ABI_ERR_CAP_DENIED,
                  "ring wrap cap-denied mmap");
        } else {
            /* Denied unsupported syscall */
            req.ecosystem = KIRA_ABI_ANDROID_BIONIC;
            req.syscall_nr = 99999ULL;
            CHECK(kira_abi_dispatch(&bridge, &req, &res) == KIRA_ABI_ERR_UNSUPPORTED,
                  "ring wrap unsupported syscall");
        }
    }

    CHECK(bridge.audit_count == KIRA_ABI_AUDIT_CAPACITY,
          "audit_count saturates at KIRA_ABI_AUDIT_CAPACITY");
    CHECK(bridge.audit_total_written == (uint64_t)total_calls,
          "audit_total_written equals total dispatched calls");
    CHECK(bridge.allowed_count + bridge.denied_count == (uint64_t)total_calls,
          "allowed + denied equals total calls");

    /* Verify oldest-to-newest sequence numbers across wrapped ring */
    uint64_t expected_first_seq = (uint64_t)(total_calls - KIRA_ABI_AUDIT_CAPACITY + 1U);
    bool seq_ok = true;
    for (uint32_t idx = 0U; idx < KIRA_ABI_AUDIT_CAPACITY; idx++) {
        kira_abi_audit_entry_t entry;
        if (kira_abi_audit_get(&bridge, idx, &entry) != KIRA_ABI_OK) {
            seq_ok = false;
            break;
        }
        if (entry.seq != expected_first_seq + (uint64_t)idx) {
            seq_ok = false;
            break;
        }
        uint64_t orig_i = entry.seq - 1ULL;
        if (entry.timestamp_ns != 1000ULL + orig_i) {
            seq_ok = false;
            break;
        }
        bool expected_allowed = ((orig_i % 3ULL) == 0ULL);
        if (entry.allowed != expected_allowed) {
            seq_ok = false;
            break;
        }
    }
    CHECK(seq_ok, "wrapped ring retains exact newest 64 entries in chronological order");

    /* Out-of-bounds index check */
    kira_abi_audit_entry_t oob;
    CHECK(kira_abi_audit_get(&bridge, KIRA_ABI_AUDIT_CAPACITY, &oob) == KIRA_ABI_ERR_INVALID,
          "audit_get rejects out-of-bounds index");
}

static void test_error_handling_and_helpers(void) {
    kira_abi_bridge_t bridge;
    kira_abi_guest_req_t req = { 0 };
    kira_abi_translated_t tx;

    CHECK(kira_abi_bridge_init(NULL, KIRA_ABI_CAP_ALL, NULL, NULL) == KIRA_ABI_ERR_INVALID,
          "init rejects NULL bridge");
    CHECK(kira_abi_translate(NULL, &tx) == KIRA_ABI_ERR_INVALID,
          "translate rejects NULL req");
    CHECK(kira_abi_translate(&req, NULL) == KIRA_ABI_ERR_INVALID,
          "translate rejects NULL out");
    CHECK(kira_abi_dispatch(NULL, &req, NULL) == KIRA_ABI_ERR_INVALID,
          "dispatch rejects NULL bridge");

    CHECK(kira_abi_bridge_init(&bridge, KIRA_ABI_CAP_ALL, NULL, NULL) == KIRA_ABI_OK,
          "init bridge for helper checks");
    CHECK(kira_abi_dispatch(&bridge, NULL, NULL) == KIRA_ABI_ERR_INVALID,
          "dispatch rejects NULL req");

    CHECK(strcmp(kira_abi_ecosystem_name(KIRA_ABI_LINUX_X86_64), "linux-x86_64") == 0,
          "ecosystem name linux-x86_64");
    CHECK(strcmp(kira_abi_ecosystem_name(KIRA_ABI_WIN32_NT), "win32-nt") == 0,
          "ecosystem name win32-nt");
    CHECK(strcmp(kira_abi_ecosystem_name(KIRA_ABI_DARWIN_MACOS), "darwin-macos") == 0,
          "ecosystem name darwin-macos");
    CHECK(strcmp(kira_abi_ecosystem_name(KIRA_ABI_ANDROID_BIONIC), "android-bionic") == 0,
          "ecosystem name android-bionic");
    CHECK(strcmp(kira_abi_op_name(KIRA_ABI_OP_IPC_BINDER), "ipc.binder") == 0,
          "op name ipc.binder");
}

int main(void) {
    test_linux_abi();
    test_win32_abi();
    test_darwin_abi();
    test_android_abi();
    test_default_deny_capabilities();
    test_wx_enforcement();
    test_audit_ring_wraparound();
    test_error_handling_and_helpers();

    printf("test_exec_abi_bridge: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
