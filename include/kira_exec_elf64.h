#ifndef KIRA_EXEC_ELF64_H
#define KIRA_EXEC_ELF64_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS Live ELF64 Memory Loader (x86_64).
 *
 * Maps validated ELF64 PT_LOAD segments into live virtual memory via mmap(),
 * copies file-backed bytes, zero-fills BSS tails, enforces strict W^X via
 * mprotect(), populates an x86_64 auxiliary vector, executes entry points,
 * and tears down all mappings via munmap().
 */

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_EXEC_ELF64_MAX_SEGMENTS    32U
#define KIRA_EXEC_ELF64_MAX_AUXV        8U
#define KIRA_EXEC_ELF64_MAX_IMAGE_SIZE  (64ULL * 1024ULL * 1024ULL)

/* Status codes */
#define KIRA_EXEC_ELF64_OK                  0
#define KIRA_EXEC_ELF64_ERR_ARGS           -1
#define KIRA_EXEC_ELF64_ERR_TRUNCATED      -2
#define KIRA_EXEC_ELF64_ERR_BAD_MAGIC      -3
#define KIRA_EXEC_ELF64_ERR_UNSUPPORTED    -4
#define KIRA_EXEC_ELF64_ERR_OVERFLOW       -5
#define KIRA_EXEC_ELF64_ERR_WX             -6
#define KIRA_EXEC_ELF64_ERR_FILESZ_GT_MEMSZ -7
#define KIRA_EXEC_ELF64_ERR_NO_LOAD        -8
#define KIRA_EXEC_ELF64_ERR_TOO_MANY       -9
#define KIRA_EXEC_ELF64_ERR_OVERLAP       -10
#define KIRA_EXEC_ELF64_ERR_BAD_ENTRY     -11
#define KIRA_EXEC_ELF64_ERR_MMAP          -12
#define KIRA_EXEC_ELF64_ERR_MPROTECT      -13
#define KIRA_EXEC_ELF64_ERR_IMAGE_TOO_BIG -14

typedef struct {
    uint64_t type;
    uint64_t value;
} kira_exec_elf64_auxv_entry_t;

typedef struct {
    uint64_t at_phdr;
    uint64_t at_phnum;
    uint64_t at_entry;
    uint64_t at_pagesz;
    size_t   count;
    kira_exec_elf64_auxv_entry_t entries[KIRA_EXEC_ELF64_MAX_AUXV];
} kira_exec_elf64_auxv_t;

typedef struct {
    void    *addr;
    size_t   size;
    uint64_t vaddr;
    uint64_t memsz;
    uint64_t filesz;
    uint32_t elf_flags;
    int      prot;
} kira_exec_elf64_region_t;

typedef struct {
    bool                     loaded;
    void                    *reservation_base;
    size_t                   reservation_size;
    uintptr_t                load_bias;
    uintptr_t                entry_addr;
    size_t                   region_count;
    kira_exec_elf64_region_t regions[KIRA_EXEC_ELF64_MAX_SEGMENTS];
    kira_exec_elf64_auxv_t   auxv;
} kira_exec_elf64_image_t;

/*
 * Validate and load an ELF64 x86_64 image from memory into live virtual pages.
 * Enforces strict W^X (rejects any PT_LOAD with both PF_W and PF_X).
 * On error, all partial mappings are unmapped and out_img is zeroed.
 */
int kira_exec_elf64_load(const uint8_t *elf_bytes,
                         size_t elf_len,
                         kira_exec_elf64_image_t *out_img);

/*
 * Invoke the loaded image's entry point as a System V AMD64 function taking
 * up to four 64-bit integer arguments and returning a 64-bit integer result.
 */
int kira_exec_elf64_run_fn(const kira_exec_elf64_image_t *img,
                           int64_t arg0,
                           int64_t arg1,
                           int64_t arg2,
                           int64_t arg3,
                           int64_t *out_ret);

/*
 * Unmap all virtual memory regions owned by img via munmap() and reset img.
 * Safe to call on NULL or an already-unloaded image.
 */
void kira_exec_elf64_unload(kira_exec_elf64_image_t *img);

/* Return a short human-readable string for a status code. */
const char *kira_exec_elf64_strerror(int rc);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_EXEC_ELF64_H */
