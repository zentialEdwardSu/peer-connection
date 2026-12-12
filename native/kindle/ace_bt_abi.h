#ifndef KINDLE_ACE_BT_ABI_H
#define KINDLE_ACE_BT_ABI_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint8_t bytes[6];
} aceBT_bdAddr_t;

enum {
    ACE_BT_UUID_16 = 0,
    ACE_BT_UUID_32 = 1,
    ACE_BT_UUID_128 = 2
};

typedef struct {
    uint8_t uu[16]; /* RFC 4122 byte order, most significant byte first. */
    uint32_t type;
} aceBT_uuid_t;

/*
 * ARM32 ABI description. The format region has two bytes before the UUID
 * region. Preserve those bytes without interpreting the format encoding.
 * The UUID sits at an unaligned offset, so access the region as bytes.
 */
typedef struct {
    uint32_t blob_size;
    void *blob_data;
    uint8_t format[2];
    uint8_t uuid[20];
    uint8_t opaque[62];
} aceBT_bleGattCharacteristicsValue_t;

/*
 * Connection and status are modeled as one ARM32 word each for the observed
 * argument passing. The typedefs do not establish handle semantics or status
 * signedness. Unconfirmed callback prototypes occupy opaque ARM32 words.
 */
typedef void (*ace_bt_notify_char_cb_t)(
    uint32_t connection, aceBT_bleGattCharacteristicsValue_t value);
typedef void (*ace_bt_write_char_cb_t)(
    uint32_t connection, aceBT_bleGattCharacteristicsValue_t value,
    uint32_t status);
typedef void (*ace_bt_write_desc_cb_t)(
    uint32_t connection, aceBT_bleGattCharacteristicsValue_t value,
    uint32_t status);
typedef uint32_t ace_bt_callback_slot_t;

typedef void *aceBT_sessionHandle;

enum {
    ACE_BT_SESSION_LE_ONLY = 0,
    ACE_BT_SESSION_SERVER_DOWN = 1,
    ACE_BT_SESSION_SERVER_UP = 2
};

typedef void (*ace_bt_session_state_cb_t)(aceBT_sessionHandle, uint32_t);

typedef struct {
    uint32_t size;
    ace_bt_session_state_cb_t session_state_cb;
} aceBT_sessionCallbacks_t;

typedef struct {
    uint32_t size;
    uint32_t common_cbs_size;
    ace_bt_callback_slot_t adapter_state_cb;
    ace_bt_callback_slot_t bond_state_cb;
    ace_bt_callback_slot_t reserved;
    ace_bt_callback_slot_t ble_registered_cb;
    ace_bt_callback_slot_t connection_state_change_cb;
    ace_bt_callback_slot_t mtu_updated_cb;
    ace_bt_callback_slot_t conn_priority_cb;
} aceBT_bleCallbacks_t;

/*
 * Kindle 5.20.3 M2-A2 R0 stock libace_bt.so.1 disassembly offsets:
 *   0x153c2 aceBT_openSession, 0x15a00 aceBT_closeSession
 *   0x11f50 aceBT_getRadioState
 *   0x07e36 aceBT_bleRegister, 0x07f6c aceBT_bleDeRegister
 * The CLI starts setting up DUAL open calls at 0x8ab4 and 0xa1c6 and calls at
 * 0x8abc and 0xa1d4. The helper passes LE_ONLY (0). Open returns zero and
 * writes a handle synchronously on success. The session callback reports
 * SERVER_DOWN (0x15168) and SERVER_UP (0x14c8c), with no session-ready event.
 * A close returning -7 bypasses local cleanup. The helper reports failure
 * and exits after a single close attempt. The radio query takes only an
 * output pointer. The BLE registration signatures are static probes.
 */
typedef int32_t (*ace_bt_open_session_fn)(
    uint32_t session_type, aceBT_sessionCallbacks_t *callbacks,
    aceBT_sessionHandle *out_handle);
typedef int32_t (*ace_bt_close_session_fn)(aceBT_sessionHandle session);
typedef int32_t (*ace_bt_get_radio_state_fn)(uint32_t *out_state);
typedef int32_t (*ace_bt_ble_register_fn)(
    aceBT_sessionHandle session, aceBT_bleCallbacks_t *callbacks);
typedef int32_t (*ace_bt_ble_deregister_fn)(aceBT_sessionHandle session);

typedef struct {
    uint32_t size;
    ace_bt_callback_slot_t adv_state_changed_cb;
    ace_bt_callback_slot_t scan_state_changed_cb;
    ace_bt_callback_slot_t scan_results_cb;
    ace_bt_callback_slot_t beacon_client_registered_cb;
} aceBT_beaconCallbacks_t;

typedef struct {
    uint32_t size;
    ace_bt_callback_slot_t registered;
    ace_bt_callback_slot_t service_discovered;
    ace_bt_callback_slot_t read_char;
    ace_bt_write_char_cb_t write_char;
    ace_bt_notify_char_cb_t notify_char;
    ace_bt_write_desc_cb_t write_desc;
    ace_bt_callback_slot_t read_desc;
    ace_bt_callback_slot_t get_gatt_db;
    ace_bt_callback_slot_t execute_write;
} aceBT_bleGattClientCallbacks_t;

#if defined(__arm__) && UINTPTR_MAX == UINT32_MAX
#define ACE_BT_SIZE(type, size) _Static_assert(sizeof(type) == size, #type " size")
#define ACE_BT_OFFSET(type, field, offset) \
    _Static_assert(offsetof(type, field) == offset, #type "." #field " offset")

ACE_BT_SIZE(void *, 4);
ACE_BT_SIZE(aceBT_bdAddr_t, 6);
ACE_BT_OFFSET(aceBT_bdAddr_t, bytes, 0);
ACE_BT_SIZE(aceBT_uuid_t, 20);
ACE_BT_OFFSET(aceBT_uuid_t, uu, 0);
ACE_BT_OFFSET(aceBT_uuid_t, type, 16);
ACE_BT_SIZE(aceBT_bleGattCharacteristicsValue_t, 92);
ACE_BT_OFFSET(aceBT_bleGattCharacteristicsValue_t, blob_size, 0);
ACE_BT_OFFSET(aceBT_bleGattCharacteristicsValue_t, blob_data, 4);
ACE_BT_OFFSET(aceBT_bleGattCharacteristicsValue_t, format, 8);
ACE_BT_OFFSET(aceBT_bleGattCharacteristicsValue_t, uuid, 10);
ACE_BT_OFFSET(aceBT_bleGattCharacteristicsValue_t, opaque, 30);

/*
 * The ARM layouts establish the offsets above. Four-byte aggregate alignment
 * is the AAPCS modeling choice used to inspect argument word placement.
 */
_Static_assert(_Alignof(aceBT_uuid_t) == 4, "UUID argument alignment");
_Static_assert(_Alignof(aceBT_bleGattCharacteristicsValue_t) == 4,
               "characteristic value argument alignment");

ACE_BT_SIZE(aceBT_sessionHandle, 4);
ACE_BT_SIZE(ace_bt_session_state_cb_t, 4);
ACE_BT_SIZE(aceBT_sessionCallbacks_t, 8);
ACE_BT_OFFSET(aceBT_sessionCallbacks_t, size, 0);
ACE_BT_OFFSET(aceBT_sessionCallbacks_t, session_state_cb, 4);
ACE_BT_SIZE(ace_bt_open_session_fn, 4);
ACE_BT_SIZE(ace_bt_close_session_fn, 4);
ACE_BT_SIZE(ace_bt_get_radio_state_fn, 4);
ACE_BT_SIZE(ace_bt_ble_register_fn, 4);
ACE_BT_SIZE(ace_bt_ble_deregister_fn, 4);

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

#undef ACE_BT_OFFSET
#undef ACE_BT_SIZE
#endif

#endif
