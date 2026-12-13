#ifndef KIRA_BLUETOOTH_HCI_H
#define KIRA_BLUETOOTH_HCI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v2.4.0 Bluetooth HCI Packet Codec & BLE Advertising Data (AD) TLV Parser.
 *
 * Pure C11, 100% self-contained, zero external libraries.
 * All public symbols are prefixed with kira_hci_ / KIRA_HCI_ to avoid
 * collisions with kira_bt or kira_avrcp.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes */
#define KIRA_HCI_OK                 0
#define KIRA_HCI_ERR_ARGS          -1
#define KIRA_HCI_ERR_TRUNCATED     -2
#define KIRA_HCI_ERR_BAD_INDICATOR -3
#define KIRA_HCI_ERR_BAD_LENGTH    -4
#define KIRA_HCI_ERR_DST_SMALL     -5
#define KIRA_HCI_ERR_MALFORMED_AD  -6
#define KIRA_HCI_ERR_OVERFLOW      -7

/* H4 UART Transport Packet Indicators (Bluetooth Core Spec Vol 4, Part A) */
#define KIRA_HCI_PKT_COMMAND        0x01U
#define KIRA_HCI_PKT_ACL_DATA       0x02U
#define KIRA_HCI_PKT_SYNC_DATA      0x03U
#define KIRA_HCI_PKT_EVENT          0x04U
#define KIRA_HCI_PKT_ISO_DATA       0x05U

/* HCI header sizes (including 1-byte H4 packet indicator) */
#define KIRA_HCI_CMD_HDR_SIZE       4U   /* indicator(1) + opcode(2) + param_len(1) */
#define KIRA_HCI_EVT_HDR_SIZE       3U   /* indicator(1) + evt_code(1) + param_len(1) */
#define KIRA_HCI_MAX_PARAM_LEN      255U
#define KIRA_HCI_MAX_CMD_PKT_SIZE   (KIRA_HCI_CMD_HDR_SIZE + KIRA_HCI_MAX_PARAM_LEN)
#define KIRA_HCI_MAX_EVT_PKT_SIZE   (KIRA_HCI_EVT_HDR_SIZE + KIRA_HCI_MAX_PARAM_LEN)

/* Common HCI Opcode Group Fields (OGF, 6-bit) */
#define KIRA_HCI_OGF_LINK_CTL       0x01U
#define KIRA_HCI_OGF_LINK_POLICY    0x02U
#define KIRA_HCI_OGF_HOST_CTL       0x03U
#define KIRA_HCI_OGF_INFO_PARAM     0x04U
#define KIRA_HCI_OGF_STATUS_PARAM   0x05U
#define KIRA_HCI_OGF_LE_CTL         0x08U
#define KIRA_HCI_OGF_VENDOR         0x3FU

/* Common HCI Event Codes */
#define KIRA_HCI_EVT_DISCONN_COMPLETE   0x05U
#define KIRA_HCI_EVT_CMD_COMPLETE       0x0EU
#define KIRA_HCI_EVT_CMD_STATUS         0x0FU
#define KIRA_HCI_EVT_NUM_COMPLETED_PKTS 0x13U
#define KIRA_HCI_EVT_LE_META            0x3EU

/* LE Meta Subevent Codes */
#define KIRA_HCI_LE_SUBEVT_ADV_REPORT       0x02U
#define KIRA_HCI_LE_SUBEVT_EXT_ADV_REPORT   0x0DU

/* BLE Advertising Data (AD) Type Codes (Assigned Numbers) */
#define KIRA_HCI_AD_FLAGS               0x01U
#define KIRA_HCI_AD_UUID16_INCOMPLETE   0x02U
#define KIRA_HCI_AD_UUID16_COMPLETE     0x03U
#define KIRA_HCI_AD_LOCAL_NAME_SHORT    0x08U
#define KIRA_HCI_AD_LOCAL_NAME_COMPLETE 0x09U
#define KIRA_HCI_AD_TX_POWER_LEVEL      0x0AU
#define KIRA_HCI_AD_MFG_SPECIFIC        0xFFU

/* BLE AD Flags bit definitions */
#define KIRA_HCI_AD_FLAG_LE_LIMITED_DISC    0x01U
#define KIRA_HCI_AD_FLAG_LE_GENERAL_DISC    0x02U
#define KIRA_HCI_AD_FLAG_BREDR_NOT_SUPP     0x04U
#define KIRA_HCI_AD_FLAG_SIMUL_LE_BREDR_C   0x08U
#define KIRA_HCI_AD_FLAG_SIMUL_LE_BREDR_H   0x10U

/* Well-known 16-bit GATT / BLE Service UUIDs */
#define KIRA_HCI_UUID_BATTERY       0x180FU
#define KIRA_HCI_UUID_HID           0x1812U
#define KIRA_HCI_UUID_LE_AUDIO      0x184EU

/* Sizing limits for parsed structures */
#define KIRA_HCI_BDADDR_LEN         6U
#define KIRA_HCI_BDADDR_STR_LEN     18U  /* "AA:BB:CC:DD:EE:FF" + '\0' */
#define KIRA_HCI_MAX_UUID16         16U
#define KIRA_HCI_MAX_NAME_LEN       64U
#define KIRA_HCI_MAX_MFG_DATA       64U

/* Parsed HCI Command Packet (H4 indicator 0x01) */
typedef struct {
    uint16_t opcode;
    uint8_t  ogf;
    uint16_t ocf;
    uint8_t  param_len;
    uint8_t  params[KIRA_HCI_MAX_PARAM_LEN];
} kira_hci_cmd_t;

/* Parsed HCI Event Packet (H4 indicator 0x04) */
typedef struct {
    uint8_t  event_code;
    uint8_t  param_len;
    uint8_t  params[KIRA_HCI_MAX_PARAM_LEN];
} kira_hci_event_t;

/* Parsed HCI Command Complete Event payload (event_code == 0x0E) */
typedef struct {
    uint8_t        num_hci_cmd_packets;
    uint16_t       opcode;
    uint8_t        ogf;
    uint16_t       ocf;
    uint8_t        status;
    uint8_t        return_param_len;
    const uint8_t *return_params;
} kira_hci_cmd_complete_t;

/* Parsed BLE Advertising Data (AD) TLV payload */
typedef struct {
    bool     has_flags;
    uint8_t  flags;

    size_t   uuid16_count;
    uint16_t uuid16_list[KIRA_HCI_MAX_UUID16];
    bool     uuid16_complete;
    bool     has_hid_service;
    bool     has_battery_service;
    bool     has_le_audio_service;

    bool     has_local_name;
    bool     local_name_complete;
    char     local_name[KIRA_HCI_MAX_NAME_LEN];

    bool     has_tx_power;
    int8_t   tx_power_dbm;

    bool     has_mfg_data;
    uint16_t mfg_company_id;
    size_t   mfg_data_len;
    uint8_t  mfg_data[KIRA_HCI_MAX_MFG_DATA];

    size_t   ad_structure_count;
    size_t   unknown_ad_count;
} kira_hci_ble_adv_t;

/* Parsed single LE Advertising Report entry (LE Meta subevent 0x02) */
typedef struct {
    uint8_t            event_type;
    uint8_t            addr_type;
    uint8_t            bdaddr[KIRA_HCI_BDADDR_LEN];
    uint8_t            data_len;
    const uint8_t     *data;
    int8_t             rssi;
    kira_hci_ble_adv_t adv;
} kira_hci_le_adv_report_t;

/* Opcode helpers */
uint16_t kira_hci_make_opcode(uint8_t ogf, uint16_t ocf);
uint8_t  kira_hci_opcode_ogf(uint16_t opcode);
uint16_t kira_hci_opcode_ocf(uint16_t opcode);

/* HCI Command packet builder & parser */
int kira_hci_build_cmd(uint8_t *out,
                       size_t out_cap,
                       uint8_t ogf,
                       uint16_t ocf,
                       const uint8_t *params,
                       uint8_t param_len,
                       size_t *out_len);

int kira_hci_parse_cmd(const uint8_t *buf,
                       size_t buf_len,
                       kira_hci_cmd_t *out_cmd);

/* HCI Event packet builder & parser */
int kira_hci_build_event(uint8_t *out,
                         size_t out_cap,
                         uint8_t event_code,
                         const uint8_t *params,
                         uint8_t param_len,
                         size_t *out_len);

int kira_hci_parse_event(const uint8_t *buf,
                         size_t buf_len,
                         kira_hci_event_t *out_evt);

int kira_hci_parse_cmd_complete(const kira_hci_event_t *evt,
                                kira_hci_cmd_complete_t *out_cc);

/* BLE Advertising Data (AD) TLV parser */
int kira_hci_parse_ble_adv(const uint8_t *adv_data,
                           size_t adv_len,
                           kira_hci_ble_adv_t *out_adv);

/* LE Advertising Report (LE Meta subevent 0x02) first-report parser */
int kira_hci_parse_le_adv_report(const kira_hci_event_t *evt,
                                 kira_hci_le_adv_report_t *out_report);

/* Bluetooth Device Address formatter (6-byte LE -> "AA:BB:CC:DD:EE:FF") */
int kira_hci_format_bdaddr(const uint8_t bdaddr[KIRA_HCI_BDADDR_LEN],
                           char *out,
                           size_t out_cap);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_BLUETOOTH_HCI_H */
