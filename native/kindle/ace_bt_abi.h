#ifndef KINDLE_ACE_BT_ABI_H
#define KINDLE_ACE_BT_ABI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Stock Kindle Scribe 5.20.3 ACE ABI. Host mocks use native pointers. */
typedef void *aceBT_sessionHandle;
typedef void *aceBT_scanInstanceHandle;
typedef void *aceBT_bleConnHandle;
typedef int32_t aceBT_status_t;

typedef struct {
    uint8_t bytes[6];
} aceBT_bdAddr_t;

enum {
    ACE_BT_UUID_16 = 0,
    ACE_BT_UUID_32 = 1,
    ACE_BT_UUID_128 = 2,
    ACE_BT_SESSION_LE_ONLY = 0,
    ACE_BT_SESSION_SERVER_DOWN = 1,
    ACE_BT_SESSION_SERVER_UP = 2,
    ACE_BT_CONNECTION_CONNECTED = 0,
    ACE_BT_CONNECTION_DISCONNECTED = 3,
    ACE_BT_SCAN_STARTED = 2,
    ACE_BT_SCAN_STOPPED = 4,
    ACE_BT_SCAN_MODE_DEFAULT = 2,
    ACE_BT_WRITE_NO_RESPONSE = 0,
    ACE_BT_WRITE_RESPONSE = 1
};

typedef struct __attribute__((packed)) {
    /* GATT type 2 uses ATT little-endian order. Beacon AD UUID bytes are
       handled separately as part of the advertising payload. */
    uint8_t uu[16];
    uint32_t type;
} aceBT_uuid_t;

typedef struct __attribute__((packed)) {
    uint8_t bdaddr[6];
    uint32_t addr_type;
    uint8_t opaque[4];
    uint16_t payload_len;
    uint8_t payload[257];
    int32_t rssi;
} aceBT_BeaconScanResult_t;

typedef struct {
    aceBT_uuid_t uuid;
    uint8_t opaque[8];
    uint16_t blob_size;
    uint8_t *blob_data;
} aceBT_bleGattInlineDescriptor_t;

typedef struct aceBT_bleGattDescriptor_s aceBT_bleGattDescriptor_t;
struct aceBT_bleGattDescriptor_s {
    aceBT_bleGattDescriptor_t *next;
    aceBT_uuid_t uuid;
    uint8_t opaque[8];
    uint16_t blob_size;
    uint8_t *blob_data;
    uint8_t opaque_28;
    uint8_t is_notify;
    uint8_t opaque_2a[2];
};

typedef struct {
    uint16_t blob_size;
    uint8_t *blob_data;
    uint8_t format;
    uint8_t opaque_09;
    aceBT_uuid_t uuid;
    uint8_t opaque_1e[6];
    aceBT_bleGattInlineDescriptor_t inline_desc;
    uint8_t has_inline_desc;
    uint8_t is_notify;
    uint8_t opaque_4a[6];
    struct {
        aceBT_bleGattDescriptor_t *first;
        aceBT_bleGattDescriptor_t **last;
    } descs;
    uint8_t no_descriptors;
    uint8_t opaque_59[3];
} aceBT_bleGattCharacteristicsValue_t;

typedef struct aceBT_bleGattsCharRec_s aceBT_bleGattsCharRec_t;
struct aceBT_bleGattsCharRec_s {
    aceBT_bleGattsCharRec_t *next;
    aceBT_bleGattCharacteristicsValue_t value;
    uint8_t opaque_60[4];
};

typedef struct aceBT_bleGattIncludedService_s aceBT_bleGattIncludedService_t;
struct aceBT_bleGattIncludedService_s {
    aceBT_bleGattIncludedService_t *next;
    uint8_t opaque[52];
};

typedef struct {
    uint32_t service_type;
    aceBT_uuid_t uuid;
    uint8_t opaque_18[2];
    uint16_t no_characteristics;
    uint8_t opaque_1c[2];
    uint16_t no_included_services;
    struct {
        aceBT_bleGattIncludedService_t *first;
        aceBT_bleGattIncludedService_t **last;
    } included_services;
    struct {
        aceBT_bleGattsCharRec_t *first;
        aceBT_bleGattsCharRec_t **last;
    } chars;
    uint8_t opaque_30[4];
} aceBT_bleGattService_t;

typedef void (*ace_bt_session_state_cb_t)(aceBT_sessionHandle, uint32_t);
typedef void (*ace_bt_registered_cb_t)(aceBT_status_t);
typedef void (*ace_bt_connection_cb_t)(
    uint32_t, aceBT_status_t, aceBT_bleConnHandle, aceBT_bdAddr_t *);
typedef void (*ace_bt_mtu_cb_t)(aceBT_status_t, aceBT_bleConnHandle, int32_t);
typedef void (*ace_bt_conn_priority_cb_t)(aceBT_status_t, aceBT_bdAddr_t *, int32_t);
typedef void (*ace_bt_scan_state_cb_t)(
    aceBT_scanInstanceHandle, uint32_t, uint32_t, uint32_t);
typedef void (*ace_bt_scan_result_cb_t)(aceBT_scanInstanceHandle, const void *);
typedef void (*ace_bt_gatt_status_cb_t)(aceBT_bleConnHandle, aceBT_status_t);
typedef void (*ace_bt_notify_char_cb_t)(
    aceBT_bleConnHandle, aceBT_bleGattCharacteristicsValue_t);
typedef void (*ace_bt_write_char_cb_t)(
    aceBT_bleConnHandle, aceBT_bleGattCharacteristicsValue_t, aceBT_status_t);
typedef ace_bt_write_char_cb_t ace_bt_write_desc_cb_t;
typedef void (*ace_bt_gatt_db_cb_t)(aceBT_bleConnHandle, void *, uint32_t);

/* The unused and unverified callback signatures must stay null. */
typedef void (*ace_bt_unused_cb_t)(void);

typedef struct {
    size_t size;
    ace_bt_session_state_cb_t session_state_cb;
} aceBT_sessionCallbacks_t;

typedef struct {
    size_t size;
    size_t common_cbs_size;
    void (*adapter_state_cb)(uint32_t);
    ace_bt_unused_cb_t bond_state_cb;
    void *reserved;
    ace_bt_registered_cb_t ble_registered_cb;
    ace_bt_connection_cb_t connection_state_change_cb;
    ace_bt_mtu_cb_t mtu_updated_cb;
    ace_bt_conn_priority_cb_t conn_priority_cb;
} aceBT_bleCallbacks_t;

typedef struct {
    size_t size;
    ace_bt_unused_cb_t adv_state_changed_cb;
    ace_bt_scan_state_cb_t scan_state_changed_cb;
    ace_bt_scan_result_cb_t scan_results_cb;
    ace_bt_registered_cb_t beacon_client_registered_cb;
} aceBT_beaconCallbacks_t;

typedef struct {
    size_t size;
    void (*registered)(uint32_t);
    ace_bt_gatt_status_cb_t service_discovered;
    ace_bt_write_char_cb_t read_char;
    ace_bt_write_char_cb_t write_char;
    ace_bt_notify_char_cb_t notify_char;
    ace_bt_write_desc_cb_t write_desc;
    ace_bt_write_desc_cb_t read_desc;
    ace_bt_gatt_db_cb_t get_gatt_db;
    ace_bt_gatt_status_cb_t execute_write;
} aceBT_bleGattClientCallbacks_t;

/* On stock 5.20.3, open (0x153c2) returns status and writes the session
 * synchronously. The session callback reports server state changes. A close
 * result of -7 can bypass local cleanup (0x15a00), so callers report it after
 * a single close attempt. Radio query (0x11f50) takes only an output pointer.
 */
typedef aceBT_status_t (*ace_bt_get_radio_state_fn)(uint32_t *out_state);
typedef aceBT_status_t (*ace_bt_open_session_fn)(uint32_t session_type,
    aceBT_sessionCallbacks_t *callbacks, aceBT_sessionHandle *out_session);
typedef aceBT_status_t (*ace_bt_close_session_fn)(aceBT_sessionHandle session);
typedef aceBT_status_t (*ace_bt_ble_register_fn)(aceBT_sessionHandle session,
    aceBT_bleCallbacks_t *callbacks);
typedef aceBT_status_t (*ace_bt_ble_deregister_fn)(aceBT_sessionHandle session);
typedef aceBT_status_t (*ace_bt_beacon_register_fn)(aceBT_sessionHandle session,
    aceBT_beaconCallbacks_t *callbacks);
typedef aceBT_status_t (*ace_bt_beacon_deregister_fn)(aceBT_sessionHandle session);
typedef aceBT_status_t (*ace_bt_start_scan_fn)(aceBT_sessionHandle session, uint16_t mode,
    aceBT_scanInstanceHandle *out_scan);
typedef aceBT_status_t (*ace_bt_stop_scan_fn)(aceBT_scanInstanceHandle scan);
typedef aceBT_status_t (*ace_bt_gatt_register_fn)(aceBT_sessionHandle session,
    aceBT_bleGattClientCallbacks_t *callbacks);
typedef aceBT_status_t (*ace_bt_gatt_deregister_fn)(aceBT_sessionHandle session);
typedef aceBT_status_t (*ace_bt_connect_fn)(aceBT_sessionHandle session, aceBT_bdAddr_t *addr,
    uint32_t conn_param, uint32_t role, bool auto_connect, uint32_t priority);
/* aceBt_bleSetConnParam, unlike aceBT_bleRequestConnectionPriority, takes a BD_ADDR pointer. */
typedef aceBT_status_t (*ace_bt_set_conn_param_fn)(aceBT_sessionHandle session,
    aceBT_bdAddr_t *addr, uint32_t param);
typedef aceBT_status_t (*ace_bt_disconnect_fn)(aceBT_bleConnHandle conn);
typedef aceBT_status_t (*ace_bt_request_mtu_fn)(aceBT_bleConnHandle conn, int32_t mtu);
typedef aceBT_status_t (*ace_bt_get_mtu_fn)(aceBT_sessionHandle session,
    aceBT_bleConnHandle conn, int32_t *out_mtu);
typedef aceBT_status_t (*ace_bt_discover_uuid_fn)(aceBT_bleConnHandle conn, aceBT_uuid_t uuid);
typedef aceBT_status_t (*ace_bt_discover_all_fn)(aceBT_sessionHandle session,
                                                aceBT_bleConnHandle conn);
typedef aceBT_status_t (*ace_bt_get_service_fn)(aceBT_bleConnHandle conn, aceBT_uuid_t uuid);
typedef aceBT_status_t (*ace_bt_clone_service_fn)(void **out, void *source, uint32_t count);
typedef aceBT_status_t (*ace_bt_cleanup_service_fn)(void *services, uint32_t count);
typedef aceBT_status_t (*ace_bt_set_notification_fn)(aceBT_sessionHandle session,
    aceBT_bleConnHandle conn, aceBT_bleGattCharacteristicsValue_t value, bool enable);
typedef aceBT_status_t (*ace_bt_write_characteristics_fn)(aceBT_sessionHandle session,
    aceBT_bleConnHandle conn, aceBT_bleGattCharacteristicsValue_t *value,
    uint32_t request_type);

#define ACE_BT_SIZE(type, size) _Static_assert(sizeof(type) == size, #type " size")
#define ACE_BT_OFFSET(type, field, offset) \
    _Static_assert(offsetof(type, field) == offset, #type "." #field " offset")

ACE_BT_SIZE(aceBT_bdAddr_t, 6);

ACE_BT_SIZE(aceBT_uuid_t, 20);
ACE_BT_OFFSET(aceBT_uuid_t, uu, 0);
ACE_BT_OFFSET(aceBT_uuid_t, type, 16);

ACE_BT_SIZE(aceBT_BeaconScanResult_t, 277);
ACE_BT_OFFSET(aceBT_BeaconScanResult_t, bdaddr, 0);
ACE_BT_OFFSET(aceBT_BeaconScanResult_t, addr_type, 6);
ACE_BT_OFFSET(aceBT_BeaconScanResult_t, payload_len, 14);
ACE_BT_OFFSET(aceBT_BeaconScanResult_t, payload, 16);
ACE_BT_OFFSET(aceBT_BeaconScanResult_t, rssi, 273);
_Static_assert(_Alignof(aceBT_uuid_t) == 1, "packed UUID");

#if defined(__arm__) && UINTPTR_MAX == UINT32_MAX
ACE_BT_SIZE(void *, 4);

ACE_BT_SIZE(aceBT_sessionHandle, 4);

ACE_BT_SIZE(aceBT_scanInstanceHandle, 4);

ACE_BT_SIZE(aceBT_bleConnHandle, 4);

ACE_BT_SIZE(aceBT_status_t, 4);

ACE_BT_SIZE(aceBT_bleGattCharacteristicsValue_t, 92);
ACE_BT_OFFSET(aceBT_bleGattCharacteristicsValue_t, blob_size, 0);
ACE_BT_OFFSET(aceBT_bleGattCharacteristicsValue_t, blob_data, 4);
ACE_BT_OFFSET(aceBT_bleGattCharacteristicsValue_t, format, 8);
ACE_BT_OFFSET(aceBT_bleGattCharacteristicsValue_t, uuid, 10);
ACE_BT_OFFSET(aceBT_bleGattCharacteristicsValue_t, inline_desc.uuid, 36);
ACE_BT_OFFSET(aceBT_bleGattCharacteristicsValue_t, inline_desc.blob_size, 64);
ACE_BT_OFFSET(aceBT_bleGattCharacteristicsValue_t, inline_desc.blob_data, 68);
ACE_BT_OFFSET(aceBT_bleGattCharacteristicsValue_t, has_inline_desc, 72);
ACE_BT_OFFSET(aceBT_bleGattCharacteristicsValue_t, is_notify, 73);
ACE_BT_OFFSET(aceBT_bleGattCharacteristicsValue_t, descs.first, 80);
ACE_BT_OFFSET(aceBT_bleGattCharacteristicsValue_t, descs.last, 84);
ACE_BT_OFFSET(aceBT_bleGattCharacteristicsValue_t, no_descriptors, 88);

ACE_BT_SIZE(aceBT_bleGattDescriptor_t, 44);
ACE_BT_OFFSET(aceBT_bleGattDescriptor_t, next, 0);
ACE_BT_OFFSET(aceBT_bleGattDescriptor_t, uuid, 4);
ACE_BT_OFFSET(aceBT_bleGattDescriptor_t, blob_size, 32);
ACE_BT_OFFSET(aceBT_bleGattDescriptor_t, blob_data, 36);
ACE_BT_OFFSET(aceBT_bleGattDescriptor_t, is_notify, 41);

ACE_BT_SIZE(aceBT_bleGattsCharRec_t, 100);
ACE_BT_OFFSET(aceBT_bleGattsCharRec_t, next, 0);
ACE_BT_OFFSET(aceBT_bleGattsCharRec_t, value, 4);
ACE_BT_OFFSET(aceBT_bleGattsCharRec_t, opaque_60, 96);

ACE_BT_SIZE(aceBT_bleGattIncludedService_t, 56);
ACE_BT_OFFSET(aceBT_bleGattIncludedService_t, next, 0);

ACE_BT_SIZE(aceBT_bleGattService_t, 52);
ACE_BT_OFFSET(aceBT_bleGattService_t, service_type, 0);
ACE_BT_OFFSET(aceBT_bleGattService_t, uuid, 4);
ACE_BT_OFFSET(aceBT_bleGattService_t, no_characteristics, 26);
ACE_BT_OFFSET(aceBT_bleGattService_t, no_included_services, 30);
ACE_BT_OFFSET(aceBT_bleGattService_t, included_services.first, 32);
ACE_BT_OFFSET(aceBT_bleGattService_t, included_services.last, 36);
ACE_BT_OFFSET(aceBT_bleGattService_t, chars.first, 40);
ACE_BT_OFFSET(aceBT_bleGattService_t, chars.last, 44);

ACE_BT_SIZE(aceBT_sessionCallbacks_t, 8);
ACE_BT_OFFSET(aceBT_sessionCallbacks_t, size, 0);
ACE_BT_OFFSET(aceBT_sessionCallbacks_t, session_state_cb, 4);

ACE_BT_SIZE(aceBT_bleCallbacks_t, 36);
ACE_BT_OFFSET(aceBT_bleCallbacks_t, size, 0);
ACE_BT_OFFSET(aceBT_bleCallbacks_t, common_cbs_size, 4);
ACE_BT_OFFSET(aceBT_bleCallbacks_t, adapter_state_cb, 8);
ACE_BT_OFFSET(aceBT_bleCallbacks_t, bond_state_cb, 12);
ACE_BT_OFFSET(aceBT_bleCallbacks_t, reserved, 16);
ACE_BT_OFFSET(aceBT_bleCallbacks_t, ble_registered_cb, 20);
ACE_BT_OFFSET(aceBT_bleCallbacks_t, connection_state_change_cb, 24);
ACE_BT_OFFSET(aceBT_bleCallbacks_t, mtu_updated_cb, 28);
ACE_BT_OFFSET(aceBT_bleCallbacks_t, conn_priority_cb, 32);

ACE_BT_SIZE(aceBT_beaconCallbacks_t, 20);
ACE_BT_OFFSET(aceBT_beaconCallbacks_t, size, 0);
ACE_BT_OFFSET(aceBT_beaconCallbacks_t, adv_state_changed_cb, 4);
ACE_BT_OFFSET(aceBT_beaconCallbacks_t, scan_state_changed_cb, 8);
ACE_BT_OFFSET(aceBT_beaconCallbacks_t, scan_results_cb, 12);
ACE_BT_OFFSET(aceBT_beaconCallbacks_t, beacon_client_registered_cb, 16);

ACE_BT_SIZE(aceBT_bleGattClientCallbacks_t, 40);
ACE_BT_OFFSET(aceBT_bleGattClientCallbacks_t, size, 0);
ACE_BT_OFFSET(aceBT_bleGattClientCallbacks_t, registered, 4);
ACE_BT_OFFSET(aceBT_bleGattClientCallbacks_t, service_discovered, 8);
ACE_BT_OFFSET(aceBT_bleGattClientCallbacks_t, read_char, 12);
ACE_BT_OFFSET(aceBT_bleGattClientCallbacks_t, write_char, 16);
ACE_BT_OFFSET(aceBT_bleGattClientCallbacks_t, notify_char, 20);
ACE_BT_OFFSET(aceBT_bleGattClientCallbacks_t, write_desc, 24);
ACE_BT_OFFSET(aceBT_bleGattClientCallbacks_t, read_desc, 28);
ACE_BT_OFFSET(aceBT_bleGattClientCallbacks_t, get_gatt_db, 32);
ACE_BT_OFFSET(aceBT_bleGattClientCallbacks_t, execute_write, 36);
_Static_assert(_Alignof(aceBT_bleGattCharacteristicsValue_t) == 4,
               "characteristic value argument alignment");
#endif

#undef ACE_BT_OFFSET
#undef ACE_BT_SIZE

#endif
