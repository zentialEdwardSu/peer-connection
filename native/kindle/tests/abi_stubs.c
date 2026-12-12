/*
 * Separate ARMv7 Thumb-2 object for static inspection. The mock relocations
 * stay unresolved and this object must never be linked into the helper.
 */
#include "../ace_runtime.h"

#if !defined(__arm__) || UINTPTR_MAX != UINT32_MAX
#error "ABI call probes require 32-bit ARM"
#endif

#define CHECK_TYPE(name, field) \
    _Static_assert(_Generic(&abi_mock_##name, ace_bt_##name##_fn: 1, default: 0), \
                   "ABI probe for " #name); \
    _Static_assert(_Generic(((struct ace_api *)0)->field, \
                            ace_bt_##name##_fn: 1, default: 0), \
                   "runtime ABI for " #field)

static volatile uint32_t completed_probe;

extern aceBT_status_t abi_mock_get_radio_state(uint32_t *out_state);
CHECK_TYPE(get_radio_state, get_radio_state);

aceBT_status_t abi_probe_get_radio_state(uint32_t *out_state)
{
    aceBT_status_t status = abi_mock_get_radio_state(out_state);
    completed_probe = 1;
    return status;
}

extern aceBT_status_t abi_mock_open_session(
    uint32_t session_type,
    aceBT_sessionCallbacks_t *callbacks,
    aceBT_sessionHandle *out_session);
CHECK_TYPE(open_session, open);

aceBT_status_t abi_probe_open_session(
    aceBT_sessionCallbacks_t *callbacks,
    aceBT_sessionHandle *out_session)
{
    aceBT_status_t status = abi_mock_open_session(ACE_BT_SESSION_LE_ONLY, callbacks, out_session);
    completed_probe = 2;
    return status;
}

extern aceBT_status_t abi_mock_close_session(aceBT_sessionHandle session);
CHECK_TYPE(close_session, close);

aceBT_status_t abi_probe_close_session(aceBT_sessionHandle session)
{
    aceBT_status_t status = abi_mock_close_session(session);
    completed_probe = 3;
    return status;
}

extern aceBT_status_t abi_mock_ble_register(
    aceBT_sessionHandle session,
    aceBT_bleCallbacks_t *callbacks);
CHECK_TYPE(ble_register, ble_register);

aceBT_status_t abi_probe_ble_register(
    aceBT_sessionHandle session,
    aceBT_bleCallbacks_t *callbacks)
{
    aceBT_status_t status = abi_mock_ble_register(session, callbacks);
    completed_probe = 4;
    return status;
}

extern aceBT_status_t abi_mock_ble_deregister(aceBT_sessionHandle session);
CHECK_TYPE(ble_deregister, ble_deregister);

aceBT_status_t abi_probe_ble_deregister(aceBT_sessionHandle session)
{
    aceBT_status_t status = abi_mock_ble_deregister(session);
    completed_probe = 5;
    return status;
}

extern aceBT_status_t abi_mock_beacon_register(
    aceBT_sessionHandle session,
    aceBT_beaconCallbacks_t *callbacks);
CHECK_TYPE(beacon_register, beacon_register);

aceBT_status_t abi_probe_beacon_register(
    aceBT_sessionHandle session,
    aceBT_beaconCallbacks_t *callbacks)
{
    aceBT_status_t status = abi_mock_beacon_register(session, callbacks);
    completed_probe = 6;
    return status;
}

extern aceBT_status_t abi_mock_beacon_deregister(aceBT_sessionHandle session);
CHECK_TYPE(beacon_deregister, beacon_deregister);

aceBT_status_t abi_probe_beacon_deregister(aceBT_sessionHandle session)
{
    aceBT_status_t status = abi_mock_beacon_deregister(session);
    completed_probe = 7;
    return status;
}

extern aceBT_status_t abi_mock_start_scan(
    aceBT_sessionHandle session,
    uint16_t mode,
    aceBT_scanInstanceHandle *out_scan);
CHECK_TYPE(start_scan, scan_start);

aceBT_status_t abi_probe_start_scan(
    aceBT_sessionHandle session,
    uint16_t mode,
    aceBT_scanInstanceHandle *out_scan)
{
    aceBT_status_t status = abi_mock_start_scan(session, mode, out_scan);
    completed_probe = 8;
    return status;
}

extern aceBT_status_t abi_mock_stop_scan(aceBT_scanInstanceHandle scan);
CHECK_TYPE(stop_scan, scan_stop);

aceBT_status_t abi_probe_stop_scan(aceBT_scanInstanceHandle scan)
{
    aceBT_status_t status = abi_mock_stop_scan(scan);
    completed_probe = 9;
    return status;
}

extern aceBT_status_t abi_mock_gatt_register(
    aceBT_sessionHandle session,
    aceBT_bleGattClientCallbacks_t *callbacks);
CHECK_TYPE(gatt_register, gatt_register);

aceBT_status_t abi_probe_gatt_register(
    aceBT_sessionHandle session,
    aceBT_bleGattClientCallbacks_t *callbacks)
{
    aceBT_status_t status = abi_mock_gatt_register(session, callbacks);
    completed_probe = 10;
    return status;
}

extern aceBT_status_t abi_mock_gatt_deregister(aceBT_sessionHandle session);
CHECK_TYPE(gatt_deregister, gatt_deregister);

aceBT_status_t abi_probe_gatt_deregister(aceBT_sessionHandle session)
{
    aceBT_status_t status = abi_mock_gatt_deregister(session);
    completed_probe = 11;
    return status;
}

extern aceBT_status_t abi_mock_connect(
    aceBT_sessionHandle session,
    aceBT_bdAddr_t *addr,
    uint32_t conn_param,
    uint32_t role,
    bool auto_connect,
    uint32_t priority);
CHECK_TYPE(connect, connect);

aceBT_status_t abi_probe_connect(
    aceBT_sessionHandle session,
    aceBT_bdAddr_t *addr,
    uint32_t conn_param)
{
    aceBT_status_t status = abi_mock_connect(session, addr, conn_param, 0, false, 10);
    completed_probe = 12;
    return status;
}

extern aceBT_status_t abi_mock_set_conn_param(aceBT_sessionHandle session,
                                              aceBT_bdAddr_t *addr, uint32_t param);
CHECK_TYPE(set_conn_param, set_conn_param);

aceBT_status_t abi_probe_set_conn_param(aceBT_sessionHandle session,
                                       aceBT_bdAddr_t *addr, uint32_t param)
{
    aceBT_status_t status = abi_mock_set_conn_param(session, addr, param);
    completed_probe = 39;
    return status;
}

extern aceBT_status_t abi_mock_disconnect(aceBT_bleConnHandle conn);
CHECK_TYPE(disconnect, disconnect);

aceBT_status_t abi_probe_disconnect(aceBT_bleConnHandle conn)
{
    aceBT_status_t status = abi_mock_disconnect(conn);
    completed_probe = 13;
    return status;
}

extern aceBT_status_t abi_mock_request_mtu(aceBT_bleConnHandle conn, int32_t mtu);
CHECK_TYPE(request_mtu, request_mtu);

aceBT_status_t abi_probe_request_mtu(aceBT_bleConnHandle conn, int32_t mtu)
{
    aceBT_status_t status = abi_mock_request_mtu(conn, mtu);
    completed_probe = 14;
    return status;
}

extern aceBT_status_t abi_mock_get_mtu(
    aceBT_sessionHandle session,
    aceBT_bleConnHandle conn,
    int32_t *out_mtu);
CHECK_TYPE(get_mtu, get_mtu);

aceBT_status_t abi_probe_get_mtu(
    aceBT_sessionHandle session,
    aceBT_bleConnHandle conn,
    int32_t *out_mtu)
{
    aceBT_status_t status = abi_mock_get_mtu(session, conn, out_mtu);
    completed_probe = 15;
    return status;
}

extern aceBT_status_t abi_mock_discover_uuid(aceBT_bleConnHandle conn, aceBT_uuid_t uuid);
CHECK_TYPE(discover_uuid, discover);

aceBT_status_t abi_probe_discover_uuid(aceBT_bleConnHandle conn, const aceBT_uuid_t *uuid)
{
    aceBT_status_t status = abi_mock_discover_uuid(conn, *uuid);
    completed_probe = 16;
    return status;
}

extern aceBT_status_t abi_mock_get_service(aceBT_bleConnHandle conn, aceBT_uuid_t uuid);

extern aceBT_status_t abi_mock_discover_all(aceBT_sessionHandle session,
                                            aceBT_bleConnHandle conn);
CHECK_TYPE(discover_all, discover_all);

aceBT_status_t abi_probe_discover_all(aceBT_sessionHandle session, aceBT_bleConnHandle conn)
{
    aceBT_status_t status = abi_mock_discover_all(session, conn);
    completed_probe = 22;
    return status;
}

CHECK_TYPE(get_service, get_service);

aceBT_status_t abi_probe_get_service(aceBT_bleConnHandle conn, const aceBT_uuid_t *uuid)
{
    aceBT_status_t status = abi_mock_get_service(conn, *uuid);
    completed_probe = 17;
    return status;
}

extern aceBT_status_t abi_mock_clone_service(void **out, void *source, uint32_t count);
CHECK_TYPE(clone_service, clone_service);

aceBT_status_t abi_probe_clone_service(void **out, void *source, uint32_t count)
{
    aceBT_status_t status = abi_mock_clone_service(out, source, count);
    completed_probe = 18;
    return status;
}

extern aceBT_status_t abi_mock_cleanup_service(void *services, uint32_t count);
CHECK_TYPE(cleanup_service, cleanup_service);

aceBT_status_t abi_probe_cleanup_service(void *services, uint32_t count)
{
    aceBT_status_t status = abi_mock_cleanup_service(services, count);
    completed_probe = 19;
    return status;
}

extern aceBT_status_t abi_mock_set_notification(
    aceBT_sessionHandle session,
    aceBT_bleConnHandle conn,
    aceBT_bleGattCharacteristicsValue_t value,
    bool enable);
CHECK_TYPE(set_notification, set_notification);

aceBT_status_t abi_probe_set_notification(
    aceBT_sessionHandle session,
    aceBT_bleConnHandle conn,
    const aceBT_bleGattCharacteristicsValue_t *value,
    bool enable)
{
    aceBT_status_t status = abi_mock_set_notification(session, conn, *value, enable);
    completed_probe = 20;
    return status;
}

extern aceBT_status_t abi_mock_write_characteristics(
    aceBT_sessionHandle session,
    aceBT_bleConnHandle conn,
    aceBT_bleGattCharacteristicsValue_t *value,
    uint32_t request_type);
CHECK_TYPE(write_characteristics, write_characteristics);

aceBT_status_t abi_probe_write_characteristics(
    aceBT_sessionHandle session,
    aceBT_bleConnHandle conn,
    aceBT_bleGattCharacteristicsValue_t *value,
    uint32_t request_type)
{
    aceBT_status_t status = abi_mock_write_characteristics(session, conn, value, request_type);
    completed_probe = 21;
    return status;
}

#undef CHECK_TYPE

void abi_probe_session_state(
    const aceBT_sessionCallbacks_t *callbacks,
    aceBT_sessionHandle session,
    uint32_t state)
{
    callbacks->session_state_cb(session, state);
    completed_probe = 22;
}

void abi_probe_ble_registered(
    const aceBT_bleCallbacks_t *callbacks,
    aceBT_status_t status)
{
    callbacks->ble_registered_cb(status);
    completed_probe = 23;
}

void abi_probe_connection(
    const aceBT_bleCallbacks_t *callbacks,
    uint32_t state,
    aceBT_status_t status,
    aceBT_bleConnHandle conn,
    aceBT_bdAddr_t *addr)
{
    callbacks->connection_state_change_cb(state, status, conn, addr);
    completed_probe = 24;
}

void abi_probe_mtu_updated(
    const aceBT_bleCallbacks_t *callbacks,
    aceBT_status_t status,
    aceBT_bleConnHandle conn,
    int32_t mtu)
{
    callbacks->mtu_updated_cb(status, conn, mtu);
    completed_probe = 25;
}

void abi_probe_conn_priority(
    const aceBT_bleCallbacks_t *callbacks,
    aceBT_status_t status,
    aceBT_bdAddr_t *addr,
    int32_t priority)
{
    callbacks->conn_priority_cb(status, addr, priority);
    completed_probe = 40;
}

void abi_probe_beacon_registered(
    const aceBT_beaconCallbacks_t *callbacks,
    aceBT_status_t status)
{
    callbacks->beacon_client_registered_cb(status);
    completed_probe = 26;
}

void abi_probe_scan_state(
    const aceBT_beaconCallbacks_t *callbacks,
    aceBT_scanInstanceHandle scan,
    uint32_t state,
    uint32_t interval,
    uint32_t window)
{
    callbacks->scan_state_changed_cb(scan, state, interval, window);
    completed_probe = 27;
}

void abi_probe_scan_result(
    const aceBT_beaconCallbacks_t *callbacks,
    aceBT_scanInstanceHandle scan,
    const void *record)
{
    callbacks->scan_results_cb(scan, record);
    completed_probe = 28;
}

void abi_probe_gatt_registered(
    const aceBT_bleGattClientCallbacks_t *callbacks,
    uint32_t state)
{
    callbacks->registered(state);
    completed_probe = 29;
}

void abi_probe_service_discovered(
    const aceBT_bleGattClientCallbacks_t *callbacks,
    aceBT_bleConnHandle conn,
    aceBT_status_t status)
{
    callbacks->service_discovered(conn, status);
    completed_probe = 30;
}

void abi_probe_read_char(
    const aceBT_bleGattClientCallbacks_t *callbacks,
    aceBT_bleConnHandle conn,
    const aceBT_bleGattCharacteristicsValue_t *value,
    aceBT_status_t status)
{
    callbacks->read_char(conn, *value, status);
    completed_probe = 31;
}

void abi_probe_write_char(
    const aceBT_bleGattClientCallbacks_t *callbacks,
    aceBT_bleConnHandle conn,
    const aceBT_bleGattCharacteristicsValue_t *value,
    aceBT_status_t status)
{
    callbacks->write_char(conn, *value, status);
    completed_probe = 32;
}

void abi_probe_notify_char(
    const aceBT_bleGattClientCallbacks_t *callbacks,
    aceBT_bleConnHandle conn,
    const aceBT_bleGattCharacteristicsValue_t *value)
{
    callbacks->notify_char(conn, *value);
    completed_probe = 33;
}

void abi_probe_write_desc(
    const aceBT_bleGattClientCallbacks_t *callbacks,
    aceBT_bleConnHandle conn,
    const aceBT_bleGattCharacteristicsValue_t *value,
    aceBT_status_t status)
{
    callbacks->write_desc(conn, *value, status);
    completed_probe = 34;
}

void abi_probe_read_desc(
    const aceBT_bleGattClientCallbacks_t *callbacks,
    aceBT_bleConnHandle conn,
    const aceBT_bleGattCharacteristicsValue_t *value,
    aceBT_status_t status)
{
    callbacks->read_desc(conn, *value, status);
    completed_probe = 35;
}

void abi_probe_get_gatt_db(
    const aceBT_bleGattClientCallbacks_t *callbacks,
    aceBT_bleConnHandle conn,
    void *services,
    uint32_t count)
{
    callbacks->get_gatt_db(conn, services, count);
    completed_probe = 36;
}

void abi_probe_execute_write(
    const aceBT_bleGattClientCallbacks_t *callbacks,
    aceBT_bleConnHandle conn,
    aceBT_status_t status)
{
    callbacks->execute_write(conn, status);
    completed_probe = 37;
}

void abi_probe_adapter_state(const aceBT_bleCallbacks_t *callbacks, uint32_t state)
{
    callbacks->adapter_state_cb(state);
    completed_probe = 38;
}
