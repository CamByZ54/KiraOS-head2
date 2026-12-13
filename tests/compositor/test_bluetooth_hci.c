#include "kira_bluetooth_hci.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_opcode_helpers(void)
{
    uint16_t reset_op = kira_hci_make_opcode(KIRA_HCI_OGF_HOST_CTL, 0x0003U);
    assert(reset_op == 0x0C03U);
    assert(kira_hci_opcode_ogf(reset_op) == 0x03U);
    assert(kira_hci_opcode_ocf(reset_op) == 0x0003U);

    uint16_t le_scan_op = kira_hci_make_opcode(KIRA_HCI_OGF_LE_CTL, 0x000CU);
    assert(le_scan_op == 0x200CU);
    assert(kira_hci_opcode_ogf(le_scan_op) == 0x08U);
    assert(kira_hci_opcode_ocf(le_scan_op) == 0x000CU);
}

static void test_hci_cmd_build_and_parse(void)
{
    uint8_t pkt[KIRA_HCI_MAX_CMD_PKT_SIZE];
    size_t pkt_len = 0U;
    const uint8_t scan_params[2] = { 0x01U, 0x01U }; /* Enable=1, FilterDuplicates=1 */

    /* Build HCI LE Set Scan Enable (OGF=0x08, OCF=0x000C -> opcode 0x200C) */
    assert(kira_hci_build_cmd(pkt, sizeof(pkt),
                              KIRA_HCI_OGF_LE_CTL, 0x000CU,
                              scan_params, 2U, &pkt_len) == KIRA_HCI_OK);
    assert(pkt_len == 6U);
    assert(pkt[0] == 0x01U); /* H4 Command indicator */
    assert(pkt[1] == 0x0CU); /* Opcode LE low byte */
    assert(pkt[2] == 0x20U); /* Opcode LE high byte */
    assert(pkt[3] == 0x02U); /* Param len */
    assert(pkt[4] == 0x01U);
    assert(pkt[5] == 0x01U);

    kira_hci_cmd_t cmd;
    assert(kira_hci_parse_cmd(pkt, pkt_len, &cmd) == KIRA_HCI_OK);
    assert(cmd.opcode == 0x200CU);
    assert(cmd.ogf == 0x08U);
    assert(cmd.ocf == 0x000CU);
    assert(cmd.param_len == 2U);
    assert(cmd.params[0] == 0x01U && cmd.params[1] == 0x01U);

    /* Zero-parameter command: HCI Reset (0x0C03) */
    assert(kira_hci_build_cmd(pkt, sizeof(pkt),
                              KIRA_HCI_OGF_HOST_CTL, 0x0003U,
                              NULL, 0U, &pkt_len) == KIRA_HCI_OK);
    assert(pkt_len == 4U);
    assert(kira_hci_parse_cmd(pkt, pkt_len, &cmd) == KIRA_HCI_OK);
    assert(cmd.opcode == 0x0C03U);
    assert(cmd.param_len == 0U);

    /* Error cases */
    assert(kira_hci_build_cmd(pkt, 3U, KIRA_HCI_OGF_HOST_CTL, 0x0003U,
                              NULL, 0U, &pkt_len) == KIRA_HCI_ERR_DST_SMALL);
    assert(kira_hci_build_cmd(pkt, sizeof(pkt), 0x40U, 0x0001U,
                              NULL, 0U, &pkt_len) == KIRA_HCI_ERR_ARGS);
    assert(kira_hci_parse_cmd(pkt, 3U, &cmd) == KIRA_HCI_ERR_TRUNCATED);

    pkt[0] = 0x04U; /* Wrong indicator */
    assert(kira_hci_parse_cmd(pkt, 4U, &cmd) == KIRA_HCI_ERR_BAD_INDICATOR);

    /* Truncated payload */
    const uint8_t trunc_cmd[5] = { 0x01U, 0x0CU, 0x20U, 0x02U, 0x01U };
    assert(kira_hci_parse_cmd(trunc_cmd, sizeof(trunc_cmd), &cmd) == KIRA_HCI_ERR_TRUNCATED);
}

static void test_hci_event_parse(void)
{
    /* HCI Command Complete Event for HCI Reset (0x0C03), status 0x00 */
    const uint8_t cc_params[4] = { 0x01U, 0x03U, 0x0CU, 0x00U };
    uint8_t evt_buf[KIRA_HCI_MAX_EVT_PKT_SIZE];
    size_t evt_len = 0U;

    assert(kira_hci_build_event(evt_buf, sizeof(evt_buf),
                                KIRA_HCI_EVT_CMD_COMPLETE,
                                cc_params, 4U, &evt_len) == KIRA_HCI_OK);
    assert(evt_len == 7U);
    assert(evt_buf[0] == 0x04U);
    assert(evt_buf[1] == 0x0EU);
    assert(evt_buf[2] == 0x04U);

    kira_hci_event_t evt;
    assert(kira_hci_parse_event(evt_buf, evt_len, &evt) == KIRA_HCI_OK);
    assert(evt.event_code == KIRA_HCI_EVT_CMD_COMPLETE);
    assert(evt.param_len == 4U);

    kira_hci_cmd_complete_t cc;
    assert(kira_hci_parse_cmd_complete(&evt, &cc) == KIRA_HCI_OK);
    assert(cc.num_hci_cmd_packets == 1U);
    assert(cc.opcode == 0x0C03U);
    assert(cc.ogf == KIRA_HCI_OGF_HOST_CTL);
    assert(cc.ocf == 0x0003U);
    assert(cc.status == 0x00U);
    assert(cc.return_param_len == 0U);
    assert(cc.return_params == NULL);

    /* Error cases */
    assert(kira_hci_parse_event(evt_buf, 2U, &evt) == KIRA_HCI_ERR_TRUNCATED);
    assert(kira_hci_parse_event(evt_buf, 6U, &evt) == KIRA_HCI_ERR_TRUNCATED);
    evt_buf[0] = 0x01U;
    assert(kira_hci_parse_event(evt_buf, evt_len, &evt) == KIRA_HCI_ERR_BAD_INDICATOR);
}

static void test_ble_adv_tlv_parser(void)
{
    /*
     * Realistic BLE advertising payload containing:
     * - 0x01 Flags: 0x06 (LE General Discoverable + BR/EDR Not Supported)
     * - 0x03 Complete 16-bit UUIDs: 0x1812 (HID), 0x180F (Battery), 0x184E (LE Audio)
     * - 0x09 Complete Local Name: "KiraBuds"
     * - 0x0A TX Power Level: -8 dBm (0xF8)
     * - 0xFF Manufacturer Specific: Company ID 0x00E0 (Google), payload {0xCA, 0xFE}
     * - 0x19 Appearance (unknown/unhandled type -> safely skipped)
     * - 0x00 zero-padding terminator
     */
    const uint8_t adv_payload[] = {
        0x02U, 0x01U, 0x06U,
        0x07U, 0x03U, 0x12U, 0x18U, 0x0FU, 0x18U, 0x4EU, 0x18U,
        0x09U, 0x09U, 'K', 'i', 'r', 'a', 'B', 'u', 'd', 's',
        0x02U, 0x0AU, 0xF8U,
        0x05U, 0xFFU, 0xE0U, 0x00U, 0xCAU, 0xFEU,
        0x03U, 0x19U, 0xC1U, 0x03U,
        0x00U, 0x00U
    };

    kira_hci_ble_adv_t adv;
    assert(kira_hci_parse_ble_adv(adv_payload, sizeof(adv_payload), &adv) == KIRA_HCI_OK);

    assert(adv.has_flags);
    assert(adv.flags == (KIRA_HCI_AD_FLAG_LE_GENERAL_DISC | KIRA_HCI_AD_FLAG_BREDR_NOT_SUPP));

    assert(adv.uuid16_complete);
    assert(adv.uuid16_count == 3U);
    assert(adv.uuid16_list[0] == KIRA_HCI_UUID_HID);
    assert(adv.uuid16_list[1] == KIRA_HCI_UUID_BATTERY);
    assert(adv.uuid16_list[2] == KIRA_HCI_UUID_LE_AUDIO);
    assert(adv.has_hid_service);
    assert(adv.has_battery_service);
    assert(adv.has_le_audio_service);

    assert(adv.has_local_name);
    assert(adv.local_name_complete);
    assert(strcmp(adv.local_name, "KiraBuds") == 0);

    assert(adv.has_tx_power);
    assert(adv.tx_power_dbm == -8);

    assert(adv.has_mfg_data);
    assert(adv.mfg_company_id == 0x00E0U);
    assert(adv.mfg_data_len == 2U);
    assert(adv.mfg_data[0] == 0xCAU && adv.mfg_data[1] == 0xFEU);

    assert(adv.ad_structure_count == 6U);
    assert(adv.unknown_ad_count == 1U);

    /* Test Shortened Local Name (0x08) and Incomplete UUID16 (0x02) */
    const uint8_t short_adv[] = {
        0x03U, 0x02U, 0x12U, 0x18U,
        0x05U, 0x08U, 'K', 'i', 'r', 'a',
        0x02U, 0x0AU, 0x04U /* +4 dBm */
    };
    assert(kira_hci_parse_ble_adv(short_adv, sizeof(short_adv), &adv) == KIRA_HCI_OK);
    assert(!adv.uuid16_complete);
    assert(adv.has_hid_service && !adv.has_battery_service && !adv.has_le_audio_service);
    assert(adv.has_local_name && !adv.local_name_complete);
    assert(strcmp(adv.local_name, "Kira") == 0);
    assert(adv.has_tx_power && adv.tx_power_dbm == 4);

    /* Malformed / truncated AD error checks */
    const uint8_t bad_trunc[] = { 0x05U, 0x09U, 'A', 'B' };
    assert(kira_hci_parse_ble_adv(bad_trunc, sizeof(bad_trunc), &adv) == KIRA_HCI_ERR_TRUNCATED);

    const uint8_t bad_uuid_odd[] = { 0x04U, 0x03U, 0x12U, 0x18U, 0x0FU };
    assert(kira_hci_parse_ble_adv(bad_uuid_odd, sizeof(bad_uuid_odd), &adv) == KIRA_HCI_ERR_MALFORMED_AD);

    const uint8_t bad_tx_len[] = { 0x03U, 0x0AU, 0x00U, 0x01U };
    assert(kira_hci_parse_ble_adv(bad_tx_len, sizeof(bad_tx_len), &adv) == KIRA_HCI_ERR_MALFORMED_AD);

    const uint8_t bad_mfg_short[] = { 0x02U, 0xFFU, 0x4CU };
    assert(kira_hci_parse_ble_adv(bad_mfg_short, sizeof(bad_mfg_short), &adv) == KIRA_HCI_ERR_MALFORMED_AD);
}

static void test_bdaddr_and_le_adv_report(void)
{
    /* 6-byte LE Bluetooth address -> "AA:BB:CC:DD:EE:FF" */
    const uint8_t bdaddr[KIRA_HCI_BDADDR_LEN] = {
        0xFFU, 0xEEU, 0xDDU, 0xCCU, 0xBBU, 0xAAU
    };
    char mac[KIRA_HCI_BDADDR_STR_LEN];

    assert(kira_hci_format_bdaddr(bdaddr, mac, sizeof(mac)) == KIRA_HCI_OK);
    assert(strcmp(mac, "AA:BB:CC:DD:EE:FF") == 0);
    assert(kira_hci_format_bdaddr(bdaddr, mac, 17U) == KIRA_HCI_ERR_DST_SMALL);
    assert(kira_hci_format_bdaddr(NULL, mac, sizeof(mac)) == KIRA_HCI_ERR_ARGS);

    /* Full LE Meta Advertising Report (0x3E, subevent 0x02) end-to-end */
    const uint8_t adv_data[] = {
        0x02U, 0x01U, 0x06U,
        0x03U, 0x03U, 0x0FU, 0x18U,
        0x07U, 0x09U, 'K', 'i', 'r', 'a', 'O', 'S'
    };
    uint8_t le_params[12U + sizeof(adv_data)];
    le_params[0] = KIRA_HCI_LE_SUBEVT_ADV_REPORT;
    le_params[1] = 1U;    /* Num_Reports */
    le_params[2] = 0x00U; /* ADV_IND */
    le_params[3] = 0x01U; /* Random Device Address */
    memcpy(&le_params[4], bdaddr, KIRA_HCI_BDADDR_LEN);
    le_params[10] = (uint8_t)sizeof(adv_data);
    memcpy(&le_params[11], adv_data, sizeof(adv_data));
    le_params[11U + sizeof(adv_data)] = (uint8_t)((int8_t)-62); /* RSSI -62 dBm */

    uint8_t raw_evt[KIRA_HCI_MAX_EVT_PKT_SIZE];
    size_t raw_evt_len = 0U;
    assert(kira_hci_build_event(raw_evt, sizeof(raw_evt),
                                KIRA_HCI_EVT_LE_META,
                                le_params, (uint8_t)sizeof(le_params),
                                &raw_evt_len) == KIRA_HCI_OK);

    kira_hci_event_t evt;
    assert(kira_hci_parse_event(raw_evt, raw_evt_len, &evt) == KIRA_HCI_OK);

    kira_hci_le_adv_report_t report;
    assert(kira_hci_parse_le_adv_report(&evt, &report) == KIRA_HCI_OK);
    assert(report.event_type == 0x00U);
    assert(report.addr_type == 0x01U);
    assert(report.rssi == -62);
    assert(report.adv.has_battery_service);
    assert(strcmp(report.adv.local_name, "KiraOS") == 0);

    char report_mac[KIRA_HCI_BDADDR_STR_LEN];
    assert(kira_hci_format_bdaddr(report.bdaddr, report_mac, sizeof(report_mac)) == KIRA_HCI_OK);
    assert(strcmp(report_mac, "AA:BB:CC:DD:EE:FF") == 0);
}

int main(void)
{
    test_opcode_helpers();
    test_hci_cmd_build_and_parse();
    test_hci_event_parse();
    test_ble_adv_tlv_parser();
    test_bdaddr_and_le_adv_report();

    printf("PASS: test_bluetooth_hci (5/5 suites: opcode, cmd, event, ble-adv-tlv, bdaddr+le-report)\n");
    return 0;
}
