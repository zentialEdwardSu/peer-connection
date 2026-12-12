/*
 * Compile this translation unit to an ARM object for disassembly only.
 * The deliberately unresolved mock targets make it unsuitable for linking.
 */
#include "../ace_bt_abi.h"

#if !defined(__arm__) || UINTPTR_MAX != UINT32_MAX
#error "ABI call probes require 32-bit ARM"
#endif

/*
 * AAPCS probes model handle, enable, request type, and status arguments as
 * 32-bit words. Their semantic types and the exported return types are
 * outside what these probes establish.
 */
extern void abi_mock_discover_uuid(uint32_t connection, aceBT_uuid_t uuid);
extern void abi_mock_set_notification(
    uint32_t session, uint32_t connection,
    aceBT_bleGattCharacteristicsValue_t value, uint32_t enable);
extern void abi_mock_write_characteristics(
    uint32_t session, uint32_t connection,
    const aceBT_bleGattCharacteristicsValue_t *value, uint32_t request_type);

extern int32_t abi_mock_open_session(
    uint32_t session_type, aceBT_sessionCallbacks_t *callbacks,
    aceBT_sessionHandle *out_handle);
extern int32_t abi_mock_close_session(aceBT_sessionHandle session);
extern int32_t abi_mock_get_radio_state(uint32_t *out_state);
extern int32_t abi_mock_ble_register(
    aceBT_sessionHandle session, aceBT_bleCallbacks_t *callbacks);
extern int32_t abi_mock_ble_deregister(aceBT_sessionHandle session);

#define CHECK_PROTOTYPE(mock, type) \
    _Static_assert(_Generic(&(mock), type: 1, default: 0), #mock " prototype")

CHECK_PROTOTYPE(abi_mock_open_session, ace_bt_open_session_fn);
CHECK_PROTOTYPE(abi_mock_close_session, ace_bt_close_session_fn);
CHECK_PROTOTYPE(abi_mock_get_radio_state, ace_bt_get_radio_state_fn);
CHECK_PROTOTYPE(abi_mock_ble_register, ace_bt_ble_register_fn);
CHECK_PROTOTYPE(abi_mock_ble_deregister, ace_bt_ble_deregister_fn);

#undef CHECK_PROTOTYPE

static volatile uint32_t completed_probe;

void abi_probe_discover_uuid(uint32_t connection, const aceBT_uuid_t *uuid)
{
    /* UUID begins in r1–r3. Its last two words use [sp] and [sp + 4]. */
    abi_mock_discover_uuid(connection, *uuid);
    completed_probe = 1;
}

void abi_probe_set_notification(
    uint32_t session, uint32_t connection,
    const aceBT_bleGattCharacteristicsValue_t *value, uint32_t enable)
{
    /* Value begins in r2–r3. The enable word follows at [sp + 84]. */
    abi_mock_set_notification(session, connection, *value, enable);
    completed_probe = 2;
}

void abi_probe_write_characteristics(
    uint32_t session, uint32_t connection,
    const aceBT_bleGattCharacteristicsValue_t *value, uint32_t request_type)
{
    /* The pointer and request type occupy r2 and r3. */
    abi_mock_write_characteristics(session, connection, value, request_type);
    completed_probe = 3;
}

void abi_probe_notify_char(
    const aceBT_bleGattClientCallbacks_t *callbacks, uint32_t connection,
    const aceBT_bleGattCharacteristicsValue_t *value)
{
    /* Value begins in r1–r3. Its remaining 80 bytes start at [sp]. */
    callbacks->notify_char(connection, *value);
    completed_probe = 4;
}

void abi_probe_write_char(
    const aceBT_bleGattClientCallbacks_t *callbacks, uint32_t connection,
    const aceBT_bleGattCharacteristicsValue_t *value, uint32_t status)
{
    /* Value begins in r1–r3. The status word follows at [sp + 80]. */
    callbacks->write_char(connection, *value, status);
    completed_probe = 5;
}

void abi_probe_write_desc(
    const aceBT_bleGattClientCallbacks_t *callbacks, uint32_t connection,
    const aceBT_bleGattCharacteristicsValue_t *value, uint32_t status)
{
    callbacks->write_desc(connection, *value, status);
    completed_probe = 6;
}

int32_t abi_probe_open_session(
    aceBT_sessionCallbacks_t *callbacks, aceBT_sessionHandle *out_handle)
{
    /* Session type, callbacks, and the output pointer occupy r0, r1, and r2. */
    int32_t status = abi_mock_open_session(
        ACE_BT_SESSION_LE_ONLY, callbacks, out_handle);
    completed_probe = 7;
    return status;
}

int32_t abi_probe_close_session(aceBT_sessionHandle session)
{
    /* The handle occupies r0. */
    int32_t status = abi_mock_close_session(session);
    completed_probe = 8;
    return status;
}

int32_t abi_probe_get_radio_state(uint32_t *out_state)
{
    /* The output pointer occupies r0. */
    int32_t status = abi_mock_get_radio_state(out_state);
    completed_probe = 9;
    return status;
}

int32_t abi_probe_ble_register(
    aceBT_sessionHandle session, aceBT_bleCallbacks_t *callbacks)
{
    /* The handle and callbacks occupy r0 and r1. */
    int32_t status = abi_mock_ble_register(session, callbacks);
    completed_probe = 10;
    return status;
}

int32_t abi_probe_ble_deregister(aceBT_sessionHandle session)
{
    /* The handle occupies r0. */
    int32_t status = abi_mock_ble_deregister(session);
    completed_probe = 11;
    return status;
}

void abi_probe_session_state(
    const aceBT_sessionCallbacks_t *callbacks, aceBT_sessionHandle session,
    uint32_t state)
{
    /* Load the callback at offset 4, then pass the handle and state in r0 and r1. */
    callbacks->session_state_cb(session, state);
    completed_probe = 12;
}
