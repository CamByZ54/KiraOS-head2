#ifndef KIRA_EXEC_DEX_VM_H
#define KIRA_EXEC_DEX_VM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS Dalvik DEX Verifier, Register-Based Bytecode VM, and APK DEX Locator
 * Pure C11, self-contained, zero external libraries.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status and error codes */
typedef enum {
    KIRA_EXEC_DEX_OK                  =  0,
    KIRA_EXEC_DEX_ERR_ARGS            = -1,
    KIRA_EXEC_DEX_ERR_TRUNCATED       = -2,
    KIRA_EXEC_DEX_ERR_MAGIC           = -3,
    KIRA_EXEC_DEX_ERR_VERSION         = -4,
    KIRA_EXEC_DEX_ERR_HEADER_SIZE     = -5,
    KIRA_EXEC_DEX_ERR_ENDIAN          = -6,
    KIRA_EXEC_DEX_ERR_FILE_SIZE       = -7,
    KIRA_EXEC_DEX_ERR_CHECKSUM        = -8,
    KIRA_EXEC_DEX_ERR_SECTION_BOUNDS  = -9,
    KIRA_EXEC_DEX_ERR_REG_BOUNDS      = -10,
    KIRA_EXEC_DEX_ERR_PC_BOUNDS       = -11,
    KIRA_EXEC_DEX_ERR_OPCODE          = -12,
    KIRA_EXEC_DEX_ERR_DIV_ZERO        = -13,
    KIRA_EXEC_DEX_ERR_ARITH_OVERFLOW  = -14,
    KIRA_EXEC_DEX_ERR_FUEL_EXHAUSTED  = -15,
    KIRA_EXEC_DEX_ERR_NO_RETURN       = -16,
    KIRA_EXEC_DEX_ERR_ZIP_FORMAT      = -17,
    KIRA_EXEC_DEX_ERR_ZIP_SLIP        = -18,
    KIRA_EXEC_DEX_ERR_NOT_FOUND       = -19,
    KIRA_EXEC_DEX_ERR_UNSUPPORTED_COMP = -20,
    KIRA_EXEC_DEX_ERR_CRC32           = -21
} kira_exec_dex_status_t;

/* Architectural constants and safety limits */
#define KIRA_EXEC_DEX_HEADER_SIZE      112U
#define KIRA_EXEC_DEX_ENDIAN_CONST     0x12345678U
#define KIRA_EXEC_DEX_MAX_FILE_SIZE    (64U * 1024U * 1024U)
#define KIRA_EXEC_DEX_MAX_REGS         64U
#define KIRA_EXEC_DEX_DEFAULT_FUEL     100000U
#define KIRA_EXEC_DEX_MAX_FUEL         100000U
#define KIRA_EXEC_DEX_MAX_ZIP_ENTRIES  65535U

/* Supported Dalvik opcodes */
#define KIRA_DEX_OP_NOP                0x00U
#define KIRA_DEX_OP_MOVE               0x01U
#define KIRA_DEX_OP_RETURN_VOID        0x0eU
#define KIRA_DEX_OP_RETURN             0x0fU
#define KIRA_DEX_OP_CONST_4            0x12U
#define KIRA_DEX_OP_CONST_16           0x13U
#define KIRA_DEX_OP_GOTO               0x28U
#define KIRA_DEX_OP_IF_EQ              0x32U
#define KIRA_DEX_OP_IF_NE              0x33U
#define KIRA_DEX_OP_ADD_INT            0x90U
#define KIRA_DEX_OP_SUB_INT            0x91U
#define KIRA_DEX_OP_MUL_INT            0x92U
#define KIRA_DEX_OP_DIV_INT            0x93U
#define KIRA_DEX_OP_ADD_INT_2ADDR      0xb0U

/* Verified Dalvik DEX header metadata */
typedef struct {
    uint8_t  magic[8];
    uint32_t version;           /* 35, 38, or 39 */
    uint32_t checksum;          /* Header Adler-32 checksum */
    uint8_t  signature[20];     /* Header SHA-1 signature bytes */
    uint32_t file_size;
    uint32_t header_size;
    uint32_t endian_tag;
    uint32_t link_size;
    uint32_t link_off;
    uint32_t map_off;
    uint32_t string_ids_size;
    uint32_t string_ids_off;
    uint32_t type_ids_size;
    uint32_t type_ids_off;
    uint32_t proto_ids_size;
    uint32_t proto_ids_off;
    uint32_t field_ids_size;
    uint32_t field_ids_off;
    uint32_t method_ids_size;
    uint32_t method_ids_off;
    uint32_t class_defs_size;
    uint32_t class_defs_off;
    uint32_t data_size;
    uint32_t data_off;
} kira_dex_header_t;

/* VM execution configuration */
typedef struct {
    uint32_t num_regs;          /* Register file size: 1..KIRA_EXEC_DEX_MAX_REGS (64) */
    uint32_t max_steps;         /* Fuel/gas limit: 0 uses KIRA_EXEC_DEX_DEFAULT_FUEL */
    const int32_t *init_regs;   /* Optional initial register values */
    uint32_t init_reg_count;    /* Number of entries in init_regs (<= num_regs) */
} kira_dex_vm_config_t;

/* VM execution result */
typedef struct {
    bool     has_return_value;
    int32_t  return_value;
    uint32_t steps_executed;
    uint32_t final_pc;
    int32_t  regs[KIRA_EXEC_DEX_MAX_REGS];
} kira_dex_vm_result_t;

/* Compute standard RFC 1950 Adler-32 checksum over buf[0..len). */
uint32_t kira_dex_compute_adler32(const uint8_t *buf, size_t len);

/*
 * Verify a Dalvik DEX buffer ("dex\n035\0", "dex\n038\0", or "dex\n039\0").
 * Validates magic, version, header size (0x70), endian tag (0x12345678),
 * file_size, Adler-32 checksum over [12..file_size), and section table bounds.
 * Populates out_hdr when non-NULL.
 */
int kira_dex_verify(const uint8_t *dex_buf,
                    size_t dex_len,
                    kira_dex_header_t *out_hdr);

/*
 * Execute Dalvik bytecode (little-endian 16-bit code units) in a bounded
 * register-based VM with strict PC bounds, <= 64 v-regs, safe arithmetic
 * trapping (div-by-zero and INT32_MIN / -1), and instruction fuel limiting.
 */
int kira_dex_vm_exec(const uint16_t *code,
                     size_t code_units,
                     const kira_dex_vm_config_t *cfg,
                     kira_dex_vm_result_t *out_res);

/*
 * Locate a stored (uncompressed, method 0) "classes.dex" entry inside an
 * in-memory .apk ZIP archive. Scans entries to reject zip-slip paths
 * (leading '/', '\\', or ".." traversal components) before returning a
 * zero-copy slice pointer and byte length into apk_buf.
 */
int kira_apk_extract_dex(const uint8_t *apk_buf,
                         size_t apk_len,
                         const uint8_t **out_dex_ptr,
                         size_t *out_dex_len);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_EXEC_DEX_VM_H */
