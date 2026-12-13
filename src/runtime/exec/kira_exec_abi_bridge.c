#include "kira_exec_abi_bridge.h"

#include <errno.h>
#include <string.h>

#define KIRA_ABI_SYNTH_BASE_ADDR  0x0000700000000000ULL
#define KIRA_ABI_PAGE_SIZE        4096ULL
#define KIRA_ABI_MAX_SYNTH_IO     (64ULL * 1024ULL * 1024ULL)

static bool kira_abi_is_wx(uint32_t prot_flags) {
    const uint32_t wx = KIRA_ABI_PROT_WRITE | KIRA_ABI_PROT_EXEC;
    return (prot_flags & wx) == wx;
}

static kira_abi_status_t kira_abi_decode_posix_prot(uint64_t raw_prot,
                                                    uint32_t *out_prot,
                                                    bool *out_wx) {
    /* Reject bits outside POSIX PROT_READ (1) | PROT_WRITE (2) | PROT_EXEC (4). */
    if ((raw_prot & ~0x7ULL) != 0ULL) {
        return KIRA_ABI_ERR_INVALID;
    }

    uint32_t prot = KIRA_ABI_PROT_NONE;
    if ((raw_prot & 0x1ULL) != 0ULL) {
        prot |= KIRA_ABI_PROT_READ;
    }
    if ((raw_prot & 0x2ULL) != 0ULL) {
        prot |= KIRA_ABI_PROT_WRITE;
    }
    if ((raw_prot & 0x4ULL) != 0ULL) {
        prot |= KIRA_ABI_PROT_EXEC;
    }

    *out_prot = prot;
    *out_wx = kira_abi_is_wx(prot);
    return KIRA_ABI_OK;
}

static kira_abi_status_t kira_abi_decode_nt_prot(uint64_t raw_prot,
                                                 uint32_t *out_prot,
                                                 bool *out_wx) {
    /* Mask out NT modifier flags (PAGE_GUARD=0x100, PAGE_NOCACHE=0x200, PAGE_WRITECOMBINE=0x400). */
    if ((raw_prot & ~0x7FFULL) != 0ULL) {
        return KIRA_ABI_ERR_INVALID;
    }

    uint32_t base = (uint32_t)(raw_prot & 0xFFU);
    uint32_t prot = KIRA_ABI_PROT_NONE;

    switch (base) {
        case KIRA_NT_PAGE_NOACCESS:
            prot = KIRA_ABI_PROT_NONE;
            break;
        case KIRA_NT_PAGE_READONLY:
            prot = KIRA_ABI_PROT_READ;
            break;
        case KIRA_NT_PAGE_READWRITE:
        case KIRA_NT_PAGE_WRITECOPY:
            prot = KIRA_ABI_PROT_READ | KIRA_ABI_PROT_WRITE;
            break;
        case KIRA_NT_PAGE_EXECUTE:
            prot = KIRA_ABI_PROT_EXEC;
            break;
        case KIRA_NT_PAGE_EXECUTE_READ:
            prot = KIRA_ABI_PROT_READ | KIRA_ABI_PROT_EXEC;
            break;
        case KIRA_NT_PAGE_EXECUTE_READWRITE:
        case KIRA_NT_PAGE_EXECUTE_WRITECOPY:
            prot = KIRA_ABI_PROT_READ | KIRA_ABI_PROT_WRITE | KIRA_ABI_PROT_EXEC;
            break;
        default:
            return KIRA_ABI_ERR_INVALID;
    }

    *out_prot = prot;
    *out_wx = kira_abi_is_wx(prot);
    return KIRA_ABI_OK;
}

static void kira_abi_audit_record(kira_abi_bridge_t *bridge,
                                  const kira_abi_guest_req_t *req,
                                  const kira_abi_translated_t *tx,
                                  kira_abi_status_t status,
                                  int64_t guest_return,
                                  bool allowed) {
    bridge->audit_total_written++;

    kira_abi_audit_entry_t *slot = &bridge->audit_ring[bridge->audit_head];
    memset(slot, 0, sizeof(*slot));

    slot->seq = bridge->audit_total_written;
    slot->timestamp_ns = (req->timestamp_ns != 0ULL) ? req->timestamp_ns : bridge->audit_total_written;
    slot->guest_syscall_nr = req->syscall_nr;
    slot->ecosystem = req->ecosystem;
    slot->op = tx ? tx->op : KIRA_ABI_OP_UNKNOWN;
    slot->required_cap = tx ? tx->required_cap : KIRA_ABI_CAP_NONE;
    slot->active_caps = bridge->capability_mask;
    slot->prot_flags = tx ? tx->prot_flags : KIRA_ABI_PROT_NONE;
    slot->status = status;
    slot->guest_return = guest_return;
    slot->allowed = allowed;

    bridge->audit_head = (bridge->audit_head + 1U) % KIRA_ABI_AUDIT_CAPACITY;
    if (bridge->audit_count < KIRA_ABI_AUDIT_CAPACITY) {
        bridge->audit_count++;
    }

    if (allowed) {
        bridge->allowed_count++;
    } else {
        bridge->denied_count++;
    }
}

kira_abi_status_t kira_abi_bridge_init(kira_abi_bridge_t *bridge,
                                       uint32_t capability_mask,
                                       kira_abi_host_fn host_fn,
                                       void *host_ctx) {
    if (!bridge) {
        return KIRA_ABI_ERR_INVALID;
    }

    memset(bridge, 0, sizeof(*bridge));
    bridge->capability_mask = capability_mask & KIRA_ABI_CAP_ALL;
    bridge->strict_wx = true;
    bridge->guest_exited = false;
    bridge->guest_exit_code = 0;
    bridge->next_synth_addr = KIRA_ABI_SYNTH_BASE_ADDR;
    bridge->host_fn = host_fn;
    bridge->host_ctx = host_ctx;

    return KIRA_ABI_OK;
}

static kira_abi_status_t kira_abi_translate_linux(const kira_abi_guest_req_t *req,
                                                  kira_abi_translated_t *out) {
    switch (req->syscall_nr) {
        case KIRA_LINUX_SYS_READ:
            out->op = KIRA_ABI_OP_IO_READ;
            out->required_cap = KIRA_ABI_CAP_IO;
            out->handle_or_fd = req->args[0];
            out->address = req->args[1];
            out->length = req->args[2];
            return KIRA_ABI_OK;

        case KIRA_LINUX_SYS_WRITE:
            out->op = KIRA_ABI_OP_IO_WRITE;
            out->required_cap = KIRA_ABI_CAP_IO;
            out->handle_or_fd = req->args[0];
            out->address = req->args[1];
            out->length = req->args[2];
            return KIRA_ABI_OK;

        case KIRA_LINUX_SYS_MMAP:
            out->op = KIRA_ABI_OP_MEM_ALLOC;
            out->required_cap = KIRA_ABI_CAP_MEM;
            out->address = req->args[0];
            out->length = req->args[1];
            out->flags = req->args[3];
            out->handle_or_fd = req->args[4];
            out->offset = req->args[5];
            return kira_abi_decode_posix_prot(req->args[2], &out->prot_flags, &out->wx_violation);

        case KIRA_LINUX_SYS_MPROTECT:
            out->op = KIRA_ABI_OP_MEM_PROTECT;
            out->required_cap = KIRA_ABI_CAP_MEM;
            out->address = req->args[0];
            out->length = req->args[1];
            return kira_abi_decode_posix_prot(req->args[2], &out->prot_flags, &out->wx_violation);

        case KIRA_LINUX_SYS_EXIT_GROUP:
            out->op = KIRA_ABI_OP_PROC_EXIT;
            out->required_cap = KIRA_ABI_CAP_PROC;
            out->exit_code = (int32_t)(req->args[0] & 0xFFFFFFFFULL);
            return KIRA_ABI_OK;

        default:
            return KIRA_ABI_ERR_UNSUPPORTED;
    }
}

static kira_abi_status_t kira_abi_translate_win32(const kira_abi_guest_req_t *req,
                                                  kira_abi_translated_t *out) {
    switch (req->syscall_nr) {
        case KIRA_NT_SYS_WRITE_FILE:
            out->op = KIRA_ABI_OP_IO_WRITE;
            out->required_cap = KIRA_ABI_CAP_IO;
            out->handle_or_fd = req->args[0];
            out->address = req->args[1];
            out->length = req->args[2];
            out->offset = req->args[3];
            return KIRA_ABI_OK;

        case KIRA_NT_SYS_ALLOCATE_VIRTUAL_MEM:
            out->op = KIRA_ABI_OP_MEM_ALLOC;
            out->required_cap = KIRA_ABI_CAP_MEM;
            out->handle_or_fd = req->args[0];
            out->address = req->args[1];
            out->length = req->args[2];
            out->flags = req->args[3];
            return kira_abi_decode_nt_prot(req->args[4], &out->prot_flags, &out->wx_violation);

        case KIRA_NT_SYS_PROTECT_VIRTUAL_MEM:
            out->op = KIRA_ABI_OP_MEM_PROTECT;
            out->required_cap = KIRA_ABI_CAP_MEM;
            out->handle_or_fd = req->args[0];
            out->address = req->args[1];
            out->length = req->args[2];
            return kira_abi_decode_nt_prot(req->args[3], &out->prot_flags, &out->wx_violation);

        case KIRA_NT_SYS_TERMINATE_PROCESS:
            out->op = KIRA_ABI_OP_PROC_EXIT;
            out->required_cap = KIRA_ABI_CAP_PROC;
            out->handle_or_fd = req->args[0];
            out->exit_code = (int32_t)(req->args[1] & 0xFFFFFFFFULL);
            return KIRA_ABI_OK;

        default:
            return KIRA_ABI_ERR_UNSUPPORTED;
    }
}

static kira_abi_status_t kira_abi_translate_darwin(const kira_abi_guest_req_t *req,
                                                   kira_abi_translated_t *out) {
    switch (req->syscall_nr) {
        case KIRA_DARWIN_SYS_READ:
            out->op = KIRA_ABI_OP_IO_READ;
            out->required_cap = KIRA_ABI_CAP_IO;
            out->handle_or_fd = req->args[0];
            out->address = req->args[1];
            out->length = req->args[2];
            return KIRA_ABI_OK;

        case KIRA_DARWIN_SYS_WRITE:
            out->op = KIRA_ABI_OP_IO_WRITE;
            out->required_cap = KIRA_ABI_CAP_IO;
            out->handle_or_fd = req->args[0];
            out->address = req->args[1];
            out->length = req->args[2];
            return KIRA_ABI_OK;

        case KIRA_DARWIN_SYS_MMAP:
            out->op = KIRA_ABI_OP_MEM_ALLOC;
            out->required_cap = KIRA_ABI_CAP_MEM;
            out->address = req->args[0];
            out->length = req->args[1];
            out->flags = req->args[3];
            out->handle_or_fd = req->args[4];
            out->offset = req->args[5];
            return kira_abi_decode_posix_prot(req->args[2], &out->prot_flags, &out->wx_violation);

        case KIRA_DARWIN_SYS_EXIT:
            out->op = KIRA_ABI_OP_PROC_EXIT;
            out->required_cap = KIRA_ABI_CAP_PROC;
            out->exit_code = (int32_t)(req->args[0] & 0xFFFFFFFFULL);
            return KIRA_ABI_OK;

        default:
            return KIRA_ABI_ERR_UNSUPPORTED;
    }
}

static kira_abi_status_t kira_abi_translate_android(const kira_abi_guest_req_t *req,
                                                    kira_abi_translated_t *out) {
    switch (req->syscall_nr) {
        case KIRA_ANDROID_SYS_WRITE:
            out->op = KIRA_ABI_OP_IO_WRITE;
            out->required_cap = KIRA_ABI_CAP_IO;
            out->handle_or_fd = req->args[0];
            out->address = req->args[1];
            out->length = req->args[2];
            return KIRA_ABI_OK;

        case KIRA_ANDROID_BINDER_WRITE_READ:
            out->op = KIRA_ABI_OP_IPC_BINDER;
            out->required_cap = KIRA_ABI_CAP_IO;
            out->handle_or_fd = req->args[0];
            out->address = req->args[1];
            out->length = req->args[2];
            out->flags = KIRA_ANDROID_BINDER_WRITE_READ;
            return KIRA_ABI_OK;

        case KIRA_ANDROID_SYS_IOCTL:
            if (req->args[1] != KIRA_ANDROID_BINDER_WRITE_READ) {
                return KIRA_ABI_ERR_UNSUPPORTED;
            }
            out->op = KIRA_ABI_OP_IPC_BINDER;
            out->required_cap = KIRA_ABI_CAP_IO;
            out->handle_or_fd = req->args[0];
            out->flags = req->args[1];
            out->address = req->args[2];
            out->length = req->args[3];
            return KIRA_ABI_OK;

        case KIRA_ANDROID_SYS_EXIT_GROUP:
            out->op = KIRA_ABI_OP_PROC_EXIT;
            out->required_cap = KIRA_ABI_CAP_PROC;
            out->exit_code = (int32_t)(req->args[0] & 0xFFFFFFFFULL);
            return KIRA_ABI_OK;

        default:
            return KIRA_ABI_ERR_UNSUPPORTED;
    }
}

kira_abi_status_t kira_abi_translate(const kira_abi_guest_req_t *req,
                                     kira_abi_translated_t *out) {
    if (!req || !out) {
        return KIRA_ABI_ERR_INVALID;
    }

    memset(out, 0, sizeof(*out));
    out->ecosystem = req->ecosystem;
    out->guest_syscall_nr = req->syscall_nr;

    switch (req->ecosystem) {
        case KIRA_ABI_LINUX_X86_64:
            return kira_abi_translate_linux(req, out);
        case KIRA_ABI_WIN32_NT:
            return kira_abi_translate_win32(req, out);
        case KIRA_ABI_DARWIN_MACOS:
            return kira_abi_translate_darwin(req, out);
        case KIRA_ABI_ANDROID_BIONIC:
            return kira_abi_translate_android(req, out);
        default:
            return KIRA_ABI_ERR_UNSUPPORTED;
    }
}

static int64_t kira_abi_default_execute(kira_abi_bridge_t *bridge,
                                        const kira_abi_translated_t *tx) {
    switch (tx->op) {
        case KIRA_ABI_OP_IO_READ:
        case KIRA_ABI_OP_IO_WRITE: {
            uint64_t len = tx->length;
            if (len > KIRA_ABI_MAX_SYNTH_IO) {
                len = KIRA_ABI_MAX_SYNTH_IO;
            }
            return (int64_t)len;
        }

        case KIRA_ABI_OP_MEM_ALLOC: {
            uint64_t size = tx->length;
            if (size == 0ULL) {
                return -EINVAL;
            }
            uint64_t aligned = (size + (KIRA_ABI_PAGE_SIZE - 1ULL)) & ~(KIRA_ABI_PAGE_SIZE - 1ULL);
            if (aligned < size) {
                return -ENOMEM;
            }
            uint64_t mapped = (tx->address != 0ULL) ? tx->address : bridge->next_synth_addr;
            if (tx->address == 0ULL) {
                bridge->next_synth_addr += aligned;
            }
            return (int64_t)mapped;
        }

        case KIRA_ABI_OP_MEM_PROTECT:
            if (tx->length == 0ULL) {
                return -EINVAL;
            }
            return 0;

        case KIRA_ABI_OP_IPC_BINDER:
            return 0;

        case KIRA_ABI_OP_PROC_EXIT:
            bridge->guest_exited = true;
            bridge->guest_exit_code = tx->exit_code;
            return (int64_t)tx->exit_code;

        default:
            return -ENOSYS;
    }
}

kira_abi_status_t kira_abi_dispatch(kira_abi_bridge_t *bridge,
                                    const kira_abi_guest_req_t *req,
                                    kira_abi_dispatch_result_t *out_result) {
    if (!bridge || !req) {
        return KIRA_ABI_ERR_INVALID;
    }

    kira_abi_translated_t tx;
    kira_abi_status_t status = kira_abi_translate(req, &tx);
    int64_t guest_ret = 0;
    bool allowed = false;

    if (status != KIRA_ABI_OK) {
        guest_ret = (status == KIRA_ABI_ERR_UNSUPPORTED) ? -ENOSYS : -EINVAL;
        kira_abi_audit_record(bridge, req, &tx, status, guest_ret, false);
        goto done;
    }

    /* Enforce default-deny capability bitmask */
    if (tx.required_cap == KIRA_ABI_CAP_NONE ||
        (bridge->capability_mask & tx.required_cap) != tx.required_cap) {
        status = KIRA_ABI_ERR_CAP_DENIED;
        guest_ret = -EPERM;
        kira_abi_audit_record(bridge, req, &tx, status, guest_ret, false);
        goto done;
    }

    /* Reject W+X memory protection at the ABI boundary */
    if (bridge->strict_wx && (tx.wx_violation || kira_abi_is_wx(tx.prot_flags))) {
        status = KIRA_ABI_ERR_WX_DENIED;
        guest_ret = -EACCES;
        bridge->wx_denied_count++;
        kira_abi_audit_record(bridge, req, &tx, status, guest_ret, false);
        goto done;
    }

    if (bridge->host_fn) {
        kira_abi_status_t host_status = KIRA_ABI_OK;
        guest_ret = bridge->host_fn(&tx, bridge->host_ctx, &host_status);
        status = host_status;
        allowed = (status == KIRA_ABI_OK);
    } else {
        guest_ret = kira_abi_default_execute(bridge, &tx);
        status = KIRA_ABI_OK;
        allowed = true;
    }

    kira_abi_audit_record(bridge, req, &tx, status, guest_ret, allowed);

done:
    if (out_result) {
        out_result->status = status;
        out_result->op = tx.op;
        out_result->required_cap = tx.required_cap;
        out_result->guest_return = guest_ret;
        out_result->allowed = allowed;
    }
    return status;
}

kira_abi_status_t kira_abi_audit_get(const kira_abi_bridge_t *bridge,
                                     uint32_t index,
                                     kira_abi_audit_entry_t *out_entry) {
    if (!bridge || !out_entry || index >= bridge->audit_count) {
        return KIRA_ABI_ERR_INVALID;
    }

    uint32_t oldest = (bridge->audit_count < KIRA_ABI_AUDIT_CAPACITY)
                          ? 0U
                          : bridge->audit_head;
    uint32_t slot = (oldest + index) % KIRA_ABI_AUDIT_CAPACITY;
    *out_entry = bridge->audit_ring[slot];
    return KIRA_ABI_OK;
}

const char *kira_abi_ecosystem_name(kira_abi_ecosystem_t ecosystem) {
    switch (ecosystem) {
        case KIRA_ABI_LINUX_X86_64:   return "linux-x86_64";
        case KIRA_ABI_WIN32_NT:       return "win32-nt";
        case KIRA_ABI_DARWIN_MACOS:   return "darwin-macos";
        case KIRA_ABI_ANDROID_BIONIC: return "android-bionic";
        default:                      return "unknown";
    }
}

const char *kira_abi_op_name(kira_abi_op_t op) {
    switch (op) {
        case KIRA_ABI_OP_IO_READ:     return "io.read";
        case KIRA_ABI_OP_IO_WRITE:    return "io.write";
        case KIRA_ABI_OP_MEM_ALLOC:   return "mem.alloc";
        case KIRA_ABI_OP_MEM_PROTECT: return "mem.protect";
        case KIRA_ABI_OP_IPC_BINDER:  return "ipc.binder";
        case KIRA_ABI_OP_PROC_EXIT:   return "proc.exit";
        default:                      return "unknown";
    }
}
