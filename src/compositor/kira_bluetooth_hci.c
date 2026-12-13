#include "kira_bluetooth_hci.h"

#include <string.h>

static uint16_t kira_hci_read_le16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static void kira_hci_write_le16(uint8_t *p, uint16_t val)
{
    p[0] = (uint8_t)(val & 0xFFU);
    p[1] = (uint8_t)((val >> 8) & 0xFFU);
}

uint16_t kira_hci_make_opcode(uint8_t ogf, uint16_t ocf)
{
    return (uint16_t)((((uint16_t)(ogf & 0x3FU)) << 10) | (ocf & 0x03FFU));
}

uint8_t kira_hci_opcode_ogf(uint16_t opcode)
{
    return (uint8_t)((opcode >> 10) & 0x3FU);
}

uint16_t kira_hci_opcode_ocf(uint16_t opcode)
{
    return (uint16_t)(opcode & 0x03FFU);
}

int kira_hci_build_cmd(uint8_t *out,
                       size_t out_cap,
                       uint8_t ogf,
                       uint16_t ocf,
                       const uint8_t *params,
                       uint8_t param_len,
                       size_t *out_len)
{
    size_t total_len;
    uint16_t opcode;

    if (out == NULL || out_len == NULL) {
        return KIRA_HCI_ERR_ARGS;
    }
    if (ogf > 0x3FU || ocf > 0x03FFU) {
        return KIRA_HCI_ERR_ARGS;
    }
    if (param_len > 0U && params == NULL) {
        return KIRA_HCI_ERR_ARGS;
    }

    total_len = (size_t)KIRA_HCI_CMD_HDR_SIZE + (size_t)param_len;
    if (out_cap < total_len) {
        return KIRA_HCI_ERR_DST_SMALL;
    }

    opcode = kira_hci_make_opcode(ogf, ocf);
    out[0] = (uint8_t)KIRA_HCI_PKT_COMMAND;
    kira_hci_write_le16(&out[1], opcode);
    out[3] = param_len;

    if (param_len > 0U) {
        memcpy(&out[KIRA_HCI_CMD_HDR_SIZE], params, param_len);
    }

    *out_len = total_len;
    return KIRA_HCI_OK;
}

int kira_hci_parse_cmd(const uint8_t *buf,
                       size_t buf_len,
                       kira_hci_cmd_t *out_cmd)
{
    uint16_t opcode;
    uint8_t param_len;
    size_t expected_len;

    if (buf == NULL || out_cmd == NULL) {
        return KIRA_HCI_ERR_ARGS;
    }
    if (buf_len < KIRA_HCI_CMD_HDR_SIZE) {
        return KIRA_HCI_ERR_TRUNCATED;
    }
    if (buf[0] != (uint8_t)KIRA_HCI_PKT_COMMAND) {
        return KIRA_HCI_ERR_BAD_INDICATOR;
    }

    opcode = kira_hci_read_le16(&buf[1]);
    param_len = buf[3];
    expected_len = (size_t)KIRA_HCI_CMD_HDR_SIZE + (size_t)param_len;
    if (buf_len < expected_len) {
        return KIRA_HCI_ERR_TRUNCATED;
    }

    memset(out_cmd, 0, sizeof(*out_cmd));
    out_cmd->opcode = opcode;
    out_cmd->ogf = kira_hci_opcode_ogf(opcode);
    out_cmd->ocf = kira_hci_opcode_ocf(opcode);
    out_cmd->param_len = param_len;
    if (param_len > 0U) {
        memcpy(out_cmd->params, &buf[KIRA_HCI_CMD_HDR_SIZE], param_len);
    }

    return KIRA_HCI_OK;
}

int kira_hci_build_event(uint8_t *out,
                         size_t out_cap,
                         uint8_t event_code,
                         const uint8_t *params,
                         uint8_t param_len,
                         size_t *out_len)
{
    size_t total_len;

    if (out == NULL || out_len == NULL) {
        return KIRA_HCI_ERR_ARGS;
    }
    if (param_len > 0U && params == NULL) {
        return KIRA_HCI_ERR_ARGS;
    }

    total_len = (size_t)KIRA_HCI_EVT_HDR_SIZE + (size_t)param_len;
    if (out_cap < total_len) {
        return KIRA_HCI_ERR_DST_SMALL;
    }

    out[0] = (uint8_t)KIRA_HCI_PKT_EVENT;
    out[1] = event_code;
    out[2] = param_len;
    if (param_len > 0U) {
        memcpy(&out[KIRA_HCI_EVT_HDR_SIZE], params, param_len);
    }

    *out_len = total_len;
    return KIRA_HCI_OK;
}

int kira_hci_parse_event(const uint8_t *buf,
                         size_t buf_len,
                         kira_hci_event_t *out_evt)
{
    uint8_t param_len;
    size_t expected_len;

    if (buf == NULL || out_evt == NULL) {
        return KIRA_HCI_ERR_ARGS;
    }
    if (buf_len < KIRA_HCI_EVT_HDR_SIZE) {
        return KIRA_HCI_ERR_TRUNCATED;
    }
    if (buf[0] != (uint8_t)KIRA_HCI_PKT_EVENT) {
        return KIRA_HCI_ERR_BAD_INDICATOR;
    }

    param_len = buf[2];
    expected_len = (size_t)KIRA_HCI_EVT_HDR_SIZE + (size_t)param_len;
    if (buf_len < expected_len) {
        return KIRA_HCI_ERR_TRUNCATED;
    }

    memset(out_evt, 0, sizeof(*out_evt));
    out_evt->event_code = buf[1];
    out_evt->param_len = param_len;
    if (param_len > 0U) {
        memcpy(out_evt->params, &buf[KIRA_HCI_EVT_HDR_SIZE], param_len);
    }

    return KIRA_HCI_OK;
}

int kira_hci_parse_cmd_complete(const kira_hci_event_t *evt,
                                kira_hci_cmd_complete_t *out_cc)
{
    uint16_t opcode;

    if (evt == NULL || out_cc == NULL) {
        return KIRA_HCI_ERR_ARGS;
    }
    if (evt->event_code != (uint8_t)KIRA_HCI_EVT_CMD_COMPLETE) {
        return KIRA_HCI_ERR_BAD_INDICATOR;
    }
    /* Command Complete payload: num_hci_cmd_packets(1) + opcode(2) + status(1) minimum */
    if (evt->param_len < 4U) {
        return KIRA_HCI_ERR_TRUNCATED;
    }

    opcode = kira_hci_read_le16(&evt->params[1]);
    out_cc->num_hci_cmd_packets = evt->params[0];
    out_cc->opcode = opcode;
    out_cc->ogf = kira_hci_opcode_ogf(opcode);
    out_cc->ocf = kira_hci_opcode_ocf(opcode);
    out_cc->status = evt->params[3];
    out_cc->return_param_len = (uint8_t)(evt->param_len - 4U);
    out_cc->return_params = (out_cc->return_param_len > 0U) ? &evt->params[4] : NULL;

    return KIRA_HCI_OK;
}

static void kira_hci_record_uuid16(kira_hci_ble_adv_t *adv, uint16_t uuid)
{
    size_t i;

    if (uuid == KIRA_HCI_UUID_HID) {
        adv->has_hid_service = true;
    } else if (uuid == KIRA_HCI_UUID_BATTERY) {
        adv->has_battery_service = true;
    } else if (uuid == KIRA_HCI_UUID_LE_AUDIO) {
        adv->has_le_audio_service = true;
    }

    for (i = 0U; i < adv->uuid16_count; ++i) {
        if (adv->uuid16_list[i] == uuid) {
            return;
        }
    }
    if (adv->uuid16_count < KIRA_HCI_MAX_UUID16) {
        adv->uuid16_list[adv->uuid16_count++] = uuid;
    }
}

int kira_hci_parse_ble_adv(const uint8_t *adv_data,
                           size_t adv_len,
                           kira_hci_ble_adv_t *out_adv)
{
    size_t pos = 0U;

    if (out_adv == NULL) {
        return KIRA_HCI_ERR_ARGS;
    }
    if (adv_len > 0U && adv_data == NULL) {
        return KIRA_HCI_ERR_ARGS;
    }

    memset(out_adv, 0, sizeof(*out_adv));

    while (pos < adv_len) {
        uint8_t field_len = adv_data[pos];
        uint8_t ad_type;
        const uint8_t *val;
        size_t val_len;

        /* Length 0x00 marks early termination (zero-padding) per BT Core Spec */
        if (field_len == 0U) {
            break;
        }

        if ((size_t)field_len > (adv_len - pos - 1U)) {
            return KIRA_HCI_ERR_TRUNCATED;
        }

        ad_type = adv_data[pos + 1U];
        val = &adv_data[pos + 2U];
        val_len = (size_t)field_len - 1U;
        out_adv->ad_structure_count++;

        switch (ad_type) {
            case KIRA_HCI_AD_FLAGS:
                if (val_len != 1U) {
                    return KIRA_HCI_ERR_MALFORMED_AD;
                }
                out_adv->has_flags = true;
                out_adv->flags = val[0];
                break;

            case KIRA_HCI_AD_UUID16_INCOMPLETE:
            case KIRA_HCI_AD_UUID16_COMPLETE: {
                size_t i;
                if ((val_len % 2U) != 0U) {
                    return KIRA_HCI_ERR_MALFORMED_AD;
                }
                if (ad_type == KIRA_HCI_AD_UUID16_COMPLETE) {
                    out_adv->uuid16_complete = true;
                }
                for (i = 0U; i < val_len; i += 2U) {
                    uint16_t uuid = kira_hci_read_le16(&val[i]);
                    kira_hci_record_uuid16(out_adv, uuid);
                }
                break;
            }

            case KIRA_HCI_AD_LOCAL_NAME_SHORT:
            case KIRA_HCI_AD_LOCAL_NAME_COMPLETE: {
                bool is_complete = (ad_type == KIRA_HCI_AD_LOCAL_NAME_COMPLETE);
                /* Do not overwrite a Complete Local Name with a Shortened one */
                if (!out_adv->has_local_name || is_complete) {
                    size_t copy_len = val_len;
                    if (copy_len >= KIRA_HCI_MAX_NAME_LEN) {
                        copy_len = KIRA_HCI_MAX_NAME_LEN - 1U;
                    }
                    if (copy_len > 0U) {
                        memcpy(out_adv->local_name, val, copy_len);
                    }
                    out_adv->local_name[copy_len] = '\0';
                    out_adv->has_local_name = true;
                    out_adv->local_name_complete = is_complete;
                }
                break;
            }

            case KIRA_HCI_AD_TX_POWER_LEVEL:
                if (val_len != 1U) {
                    return KIRA_HCI_ERR_MALFORMED_AD;
                }
                out_adv->has_tx_power = true;
                out_adv->tx_power_dbm = (int8_t)val[0];
                break;

            case KIRA_HCI_AD_MFG_SPECIFIC: {
                size_t payload_len;
                if (val_len < 2U) {
                    return KIRA_HCI_ERR_MALFORMED_AD;
                }
                out_adv->has_mfg_data = true;
                out_adv->mfg_company_id = kira_hci_read_le16(val);
                payload_len = val_len - 2U;
                if (payload_len > KIRA_HCI_MAX_MFG_DATA) {
                    payload_len = KIRA_HCI_MAX_MFG_DATA;
                }
                out_adv->mfg_data_len = payload_len;
                if (payload_len > 0U) {
                    memcpy(out_adv->mfg_data, &val[2], payload_len);
                }
                break;
            }

            default:
                out_adv->unknown_ad_count++;
                break;
        }

        pos += 1U + (size_t)field_len;
    }

    return KIRA_HCI_OK;
}

int kira_hci_parse_le_adv_report(const kira_hci_event_t *evt,
                                 kira_hci_le_adv_report_t *out_report)
{
    uint8_t num_reports;
    uint8_t data_len;
    size_t needed;
    int rc;

    if (evt == NULL || out_report == NULL) {
        return KIRA_HCI_ERR_ARGS;
    }
    if (evt->event_code != (uint8_t)KIRA_HCI_EVT_LE_META) {
        return KIRA_HCI_ERR_BAD_INDICATOR;
    }
    /* LE Meta: subevent(1) + num_reports(1) + evt_type(1) + addr_type(1) + bdaddr(6) + data_len(1) + rssi(1) = 12 min */
    if (evt->param_len < 12U) {
        return KIRA_HCI_ERR_TRUNCATED;
    }
    if (evt->params[0] != (uint8_t)KIRA_HCI_LE_SUBEVT_ADV_REPORT) {
        return KIRA_HCI_ERR_BAD_INDICATOR;
    }

    num_reports = evt->params[1];
    if (num_reports == 0U) {
        return KIRA_HCI_ERR_BAD_LENGTH;
    }

    data_len = evt->params[10];
    needed = 12U + (size_t)data_len;
    if ((size_t)evt->param_len < needed) {
        return KIRA_HCI_ERR_TRUNCATED;
    }

    memset(out_report, 0, sizeof(*out_report));
    out_report->event_type = evt->params[2];
    out_report->addr_type = evt->params[3];
    memcpy(out_report->bdaddr, &evt->params[4], KIRA_HCI_BDADDR_LEN);
    out_report->data_len = data_len;
    out_report->data = (data_len > 0U) ? &evt->params[11] : NULL;
    out_report->rssi = (int8_t)evt->params[11U + (size_t)data_len];

    rc = kira_hci_parse_ble_adv(out_report->data, out_report->data_len, &out_report->adv);
    if (rc != KIRA_HCI_OK) {
        return rc;
    }

    return KIRA_HCI_OK;
}

int kira_hci_format_bdaddr(const uint8_t bdaddr[KIRA_HCI_BDADDR_LEN],
                           char *out,
                           size_t out_cap)
{
    static const char hex_digits[] = "0123456789ABCDEF";
    size_t pos = 0U;
    int i;

    if (bdaddr == NULL || out == NULL) {
        return KIRA_HCI_ERR_ARGS;
    }
    if (out_cap < KIRA_HCI_BDADDR_STR_LEN) {
        return KIRA_HCI_ERR_DST_SMALL;
    }

    /* Bluetooth BD_ADDR is stored in little-endian byte order on the wire */
    for (i = (int)KIRA_HCI_BDADDR_LEN - 1; i >= 0; --i) {
        uint8_t b = bdaddr[i];
        out[pos++] = hex_digits[(b >> 4) & 0x0FU];
        out[pos++] = hex_digits[b & 0x0FU];
        if (i > 0) {
            out[pos++] = ':';
        }
    }
    out[pos] = '\0';

    return KIRA_HCI_OK;
}
