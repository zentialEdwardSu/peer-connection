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
