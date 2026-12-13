#define _GNU_SOURCE
#include "kira_rescue16k.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/reboot.h>
#include <unistd.h>

#define KIRA_RESCUE_DEFAULT_TPM_PATH "/dev/tpmrm0"
#define KIRA_TPM2_PCR11_EXTEND_CMD_LEN 65U
#define KIRA_TPM2_RESP_HDR_LEN 10U
#define KIRA_TPM2_POLL_TIMEOUT_MS 500

#if defined(__GNUC__) || defined(__clang__)
#  if defined(__has_attribute) && __has_attribute(retain)
#    define KIRA_RESCUE_SECTION __attribute__((section(".kira_rescue"), used, retain))
#  else
#    define KIRA_RESCUE_SECTION __attribute__((section(".kira_rescue"), used))
#  endif
#else
#define KIRA_RESCUE_SECTION
#endif

/*
 * Static SHA-256 cap digest for PCR-11 (separator/rescue-entry marker).
 * Fixed 32-byte non-zero constant: avoids dynamic allocation or external crypto deps.
 */
static const uint8_t k_pcr11_cap_digest[32] = {
    0x4b, 0x49, 0x52, 0x41, 0x52, 0x45, 0x53, 0x43,
    0x55, 0x45, 0x31, 0x36, 0x4b, 0x50, 0x43, 0x52,
    0x31, 0x31, 0x43, 0x41, 0x50, 0x56, 0x30, 0x31,
    0x9f, 0x86, 0xd0, 0x81, 0x88, 0x4c, 0x7d, 0x65
};

KIRA_RESCUE_SECTION static void put_be16(uint8_t *dst, uint16_t v) {
    dst[0] = (uint8_t)(v >> 8);
    dst[1] = (uint8_t)(v & 0xFFU);
}

KIRA_RESCUE_SECTION static void put_be32(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)(v >> 24);
    dst[1] = (uint8_t)((v >> 16) & 0xFFU);
    dst[2] = (uint8_t)((v >> 8) & 0xFFU);
    dst[3] = (uint8_t)(v & 0xFFU);
}

KIRA_RESCUE_SECTION static uint32_t get_be32(const uint8_t *src) {
    return ((uint32_t)src[0] << 24) |
           ((uint32_t)src[1] << 16) |
           ((uint32_t)src[2] << 8)  |
           (uint32_t)src[3];
}

KIRA_RESCUE_SECTION static void build_tpm2_pcr11_extend_cmd(uint8_t cmd[KIRA_TPM2_PCR11_EXTEND_CMD_LEN]) {
    size_t off = 0;

    /* TPM2 Header (10 bytes): TPM_ST_SESSIONS, commandSize=65, TPM_CC_PCR_Extend */
    put_be16(&cmd[off], 0x8002U); off += 2;
    put_be32(&cmd[off], KIRA_TPM2_PCR11_EXTEND_CMD_LEN); off += 4;
    put_be32(&cmd[off], 0x00000182U); off += 4;

    /* Handle area (4 bytes): PCR-11 */
    put_be32(&cmd[off], 0x0000000BU); off += 4;

    /* Authorization area (4 + 9 = 13 bytes): TPM_RS_PW empty password session */
    put_be32(&cmd[off], 9U); off += 4;
    put_be32(&cmd[off], 0x40000009U); off += 4; /* TPM_RS_PW */
    put_be16(&cmd[off], 0x0000U); off += 2;     /* nonceSize = 0 */
    cmd[off++] = 0x00U;                         /* sessionAttributes = 0 */
    put_be16(&cmd[off], 0x0000U); off += 2;     /* hmacSize = 0 */

    /* Parameter area (4 + 2 + 32 = 38 bytes): TPML_DIGEST_VALUES (1 x SHA-256) */
    put_be32(&cmd[off], 1U); off += 4;          /* count = 1 */
    put_be16(&cmd[off], 0x000BU); off += 2;     /* TPM_ALG_SHA256 */
    memcpy(&cmd[off], k_pcr11_cap_digest, sizeof(k_pcr11_cap_digest));
}

KIRA_RESCUE_SECTION static ssize_t write_all_fd(int fd, const uint8_t *buf, size_t len) {
    size_t written = 0;
    while (written < len) {
        ssize_t n = write(fd, buf + written, len - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            errno = EIO;
            return -1;
        }
        written += (size_t)n;
    }
    return (ssize_t)written;
}

KIRA_RESCUE_SECTION static ssize_t read_tpm_resp(int fd, uint8_t *buf, size_t cap) {
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLIN;
    pfd.revents = 0;

    int pr;
    do {
        pr = poll(&pfd, 1, KIRA_TPM2_POLL_TIMEOUT_MS);
    } while (pr < 0 && errno == EINTR);

    if (pr <= 0) {
        if (pr == 0) {
            errno = ETIMEDOUT;
        }
        return -1;
    }

    ssize_t n;
    do {
        n = read(fd, buf, cap);
    } while (n < 0 && errno == EINTR);

    return n;
}

KIRA_RESCUE_SECTION void kira_rescue16k_init(kira_rescue_state_t *st, char initial_slot) {
    if (st == NULL) {
        return;
    }
    memset(st, 0, sizeof(*st));
    st->active_slot = (initial_slot == 'B' || initial_slot == 'b') ? 'B' : 'A';
}

KIRA_RESCUE_SECTION int kira_rescue16k_lock_memory(kira_rescue_state_t *st) {
    if (st == NULL) {
        return -EINVAL;
    }

    if (mlockall(MCL_CURRENT) == 0) {
        st->mlocked = true;
        return 0;
    }

    int err = errno;
    st->mlocked = false;
    if (err == EPERM || err == ENOMEM || err == EACCES || err == ENOSYS) {
        return 0;
    }
    return (err > 0) ? -err : -1;
}

KIRA_RESCUE_SECTION int kira_rescue16k_cap_pcr11(kira_rescue_state_t *st, const char *tpm_dev_path) {
    if (st == NULL) {
        return -EINVAL;
    }

    const char *path = (tpm_dev_path != NULL && tpm_dev_path[0] != '\0')
                           ? tpm_dev_path
                           : KIRA_RESCUE_DEFAULT_TPM_PATH;

    st->tpm_present = false;
    st->pcr11_extended = false;

    int fd = open(path, O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        int err = errno;
        if (err == ENOENT || err == ENXIO || err == ENODEV ||
            err == EACCES || err == EPERM || err == ENOTDIR) {
            return 0;
        }
        return (err > 0) ? -err : -1;
    }

    st->tpm_present = true;

    uint8_t cmd[KIRA_TPM2_PCR11_EXTEND_CMD_LEN];
    uint8_t resp[64];
    build_tpm2_pcr11_extend_cmd(cmd);

    int rc = 0;
    if (write_all_fd(fd, cmd, sizeof(cmd)) != (ssize_t)sizeof(cmd)) {
        rc = (errno > 0) ? -errno : -EIO;
        close(fd);
        return rc;
    }

    ssize_t n = read_tpm_resp(fd, resp, sizeof(resp));
    int saved_err = errno;
    close(fd);

    if (n < (ssize_t)KIRA_TPM2_RESP_HDR_LEN) {
        return (saved_err > 0) ? -saved_err : -EIO;
    }

    uint32_t tpm_rc = get_be32(&resp[6]);
    if (tpm_rc != 0U) {
        return -EIO;
    }

    st->pcr11_extended = true;
    return 0;
}

KIRA_RESCUE_SECTION kira_rescue_action_t kira_rescue16k_dispatch_key(kira_rescue_state_t *st, int ch, bool dry_run) {
    if (st == NULL) {
        return KIRA_RESCUE_KEY_NONE;
    }

    switch (ch) {
        case 'F':
        case 'f':
            st->active_slot = (st->active_slot == 'A') ? 'B' : 'A';
            st->flip_count++;
            return KIRA_RESCUE_KEY_FLIP_AB;

        case 'R':
        case 'r':
            if (!dry_run) {
                sync();
                (void)reboot(RB_AUTOBOOT);
            }
            return KIRA_RESCUE_KEY_REBOOT;

        case 'P':
        case 'p':
            if (!dry_run) {
                sync();
                (void)reboot(RB_POWER_OFF);
            }
            return KIRA_RESCUE_KEY_POWEROFF;

        default:
            /* Strict 3-key surface: zero REPL, zero shell, count rejected inputs. */
            st->rejected_keys++;
            return KIRA_RESCUE_KEY_NONE;
    }
}

KIRA_RESCUE_SECTION int kira_rescue16k_format_status_json(const kira_rescue_state_t *st, char *buf, size_t cap) {
    if (st == NULL || buf == NULL || cap == 0U) {
        return -EINVAL;
    }

    char slot = (st->active_slot == 'B') ? 'B' : 'A';
    int n = snprintf(
        buf,
        cap,
        "{\"mlocked\":%s,\"tpm_present\":%s,\"pcr11_extended\":%s,"
        "\"active_slot\":\"%c\",\"flip_count\":%u,\"rejected_keys\":%u,"
        "\"max_code_bytes\":%u}",
        st->mlocked ? "true" : "false",
        st->tpm_present ? "true" : "false",
        st->pcr11_extended ? "true" : "false",
        slot,
        (unsigned int)st->flip_count,
        (unsigned int)st->rejected_keys,
        (unsigned int)KIRA_RESCUE_MAX_CODE_BYTES);

    if (n < 0) {
        return -EIO;
    }
    if ((size_t)n >= cap) {
        return -ENOSPC;
    }
    return n;
}

int kira_rescue16k_selftest(void) {
    kira_rescue_state_t st;
    char json[256];

    kira_rescue16k_init(&st, 'A');
    if (st.active_slot != 'A' || st.flip_count != 0U || st.rejected_keys != 0U ||
        st.mlocked || st.tpm_present || st.pcr11_extended) {
        return -1;
    }

    if (kira_rescue16k_lock_memory(&st) != 0) {
        return -2;
    }

    if (kira_rescue16k_cap_pcr11(&st, "/nonexistent/kira_rescue_tpmrm0") != 0) {
        return -3;
    }
    if (st.tpm_present || st.pcr11_extended) {
        return -4;
    }

    if (kira_rescue16k_dispatch_key(&st, 'f', true) != KIRA_RESCUE_KEY_FLIP_AB ||
        st.active_slot != 'B' || st.flip_count != 1U) {
        return -5;
    }
    if (kira_rescue16k_dispatch_key(&st, 'F', true) != KIRA_RESCUE_KEY_FLIP_AB ||
        st.active_slot != 'A' || st.flip_count != 2U) {
        return -6;
    }
    if (kira_rescue16k_dispatch_key(&st, 'r', true) != KIRA_RESCUE_KEY_REBOOT) {
        return -7;
    }
    if (kira_rescue16k_dispatch_key(&st, 'P', true) != KIRA_RESCUE_KEY_POWEROFF) {
        return -8;
    }

    static const int bad_keys[] = { 'x', '/', '\n', 0, 0x1b };
    for (size_t i = 0; i < sizeof(bad_keys) / sizeof(bad_keys[0]); i++) {
        if (kira_rescue16k_dispatch_key(&st, bad_keys[i], true) != KIRA_RESCUE_KEY_NONE) {
            return -9;
        }
    }
    if (st.rejected_keys != 5U) {
        return -10;
    }

    int len = kira_rescue16k_format_status_json(&st, json, sizeof(json));
    if (len <= 0 || strstr(json, "\"active_slot\":\"A\"") == NULL ||
        strstr(json, "\"flip_count\":2") == NULL ||
        strstr(json, "\"rejected_keys\":5") == NULL) {
        return -11;
    }

    return 0;
}
