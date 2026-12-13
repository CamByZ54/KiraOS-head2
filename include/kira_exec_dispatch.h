#ifndef KIRA_EXEC_DISPATCH_H
#define KIRA_EXEC_DISPATCH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum kira_bin_format {
    KIRA_BIN_UNKNOWN = 0,
    KIRA_BIN_ELF64,
    KIRA_BIN_PE32_PLUS,
    KIRA_BIN_MACHO64,
    KIRA_BIN_MACHO_FAT,
    KIRA_BIN_ANDROID_DEX,
    KIRA_BIN_ANDROID_APK,
    KIRA_BIN_IOS_IPA
} kira_bin_format_t;

typedef enum kira_bin_arch {
    KIRA_ARCH_UNKNOWN = 0,
    KIRA_ARCH_X86_64,
    KIRA_ARCH_AARCH64,
    KIRA_ARCH_UNIVERSAL,
    KIRA_ARCH_DALVIK_BYTECODE
} kira_bin_arch_t;

typedef enum kira_exec_route {
    KIRA_ROUTE_REJECT = 0,
    KIRA_ROUTE_NATIVE_WX,
    KIRA_ROUTE_WIN64_SHIM,
    KIRA_ROUTE_DARWIN_SHIM,
    KIRA_ROUTE_DALVIK_VM,
    KIRA_ROUTE_IPA_SANDBOX
} kira_exec_route_t;

typedef struct kira_exec_info {
    kira_bin_format_t format;
    kira_bin_arch_t   arch;
    kira_exec_route_t route;
    bool              host_native_x86_64;
    bool              requires_translation;
    bool              requires_vm;
    bool              requires_abi_shim;
    uint32_t          fat_arch_count;
    uint32_t          dex_version;
} kira_exec_info_t;

/*
 * Zero-copy guest binary format classifier and execution route selector.
 * Inspects [buf, buf + len) without allocating memory or mutating input.
 *
 * Returns 0 on success (including when the input is classified as
 * KIRA_BIN_UNKNOWN / KIRA_ROUTE_REJECT), or -1 if out is NULL.
 */
int kira_exec_classify(const uint8_t *buf, size_t len, kira_exec_info_t *out);

/* Human-readable constant string names for formats, routes, and architectures. */
const char *kira_exec_format_name(kira_bin_format_t format);
const char *kira_exec_route_name(kira_exec_route_t route);
const char *kira_exec_arch_name(kira_bin_arch_t arch);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_EXEC_DISPATCH_H */
