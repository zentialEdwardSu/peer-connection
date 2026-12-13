#pragma once

#include <stdint.h>

#ifdef NOTELINK_WINDOWS_EXPORTS
#define NL_API extern "C" __declspec(dllexport)
#else
#define NL_API extern "C" __declspec(dllimport)
#endif

enum nl_capability {
    NL_CAP_BLE_PERIPHERAL = 1,
    NL_CAP_LAN = 2,
    NL_CAP_DPAPI = 4,
    NL_CAP_BLE_CENTRAL = 8
};

NL_API int32_t nl_initialize();
NL_API int32_t nl_capabilities();
/* Fixed bootstrap UUIDs. Optional service hint, at most 31 bytes.
 * 0 is Ready, 1 is ReadyWithoutHint, -1 is Failed. */
NL_API int32_t nl_ble_supported_v2();
NL_API int32_t nl_ble_start_v2(const uint8_t* hint, int32_t length);
/* Output capacity must be at least 512 bytes. Returns 1 for an event, 0 for timeout or
 * interruption by stop, and -1 for invalid arguments. The link handle is opaque.
 * Event types 1 = record, 2 = ready, 3 = closed, 4 = MTU change, 5 = overflow,
 * 6 = platform failure, 7 = candidate (opaque handle in link, empty payload).
 * Ready and MTU change carry a little-endian u16 ATT MTU. */
NL_API int32_t nl_ble_poll_v2(int32_t* type, uint64_t* link, uint8_t* payload, int32_t capacity,
    int32_t* length, int32_t timeout_ms);
NL_API int32_t nl_ble_notify_v2(uint64_t link, const uint8_t* value, int32_t length);
NL_API int32_t nl_ble_disconnect_v2(uint64_t link);
NL_API void nl_ble_stop_v2();
/* Returns 0 after stopping advertising, draining pending BLE work, and releasing the GATT provider.
 * WinRT need not report a Stopped status after StopAdvertising succeeds. */
NL_API int32_t nl_ble_stop_confirmed_v3();
NL_API int32_t nl_ble_central_supported_v4();
NL_API int32_t nl_ble_scan_start_v4();
NL_API int32_t nl_ble_connect_v4(uint64_t candidate);
NL_API int32_t nl_ble_write_v4(uint64_t link, const uint8_t* value, int32_t length);
/* On timeout the generation remains retired and must be reaped by a later stop. */
NL_API int32_t nl_ble_central_stop_confirmed_v4();

/* Concurrent dynamic UUID discovery on the default BLE adapter. The caller owns
 * distinct nonzero generations and must confirm stop before replacing each leg.
 * This profile never shares an active generation with the legacy fixed UUID APIs. */
NL_API int32_t nl_ble_discovery_supported_v5();
NL_API int32_t nl_ble_discovery_scan_start_v5(uint64_t generation);
NL_API int32_t nl_ble_discovery_advertise_v5(uint64_t generation, const uint8_t* hint, int32_t length);
/* Stops the watcher during takeover and looks up the selected candidate's exact
 * UUID. Rejects candidates whose current D1 differs from the supplied 10 bytes. */
NL_API int32_t nl_ble_discovery_connect_v5(uint64_t generation, uint64_t candidate, const uint8_t* hint, int32_t length);
NL_API int32_t nl_ble_discovery_send_v5(uint64_t generation, uint64_t link, const uint8_t* value, int32_t length);
NL_API int32_t nl_ble_discovery_disconnect_v5(uint64_t generation, uint64_t link);
NL_API int32_t nl_ble_discovery_stop_confirmed_v5(uint64_t generation);
/* Same poll contract and link events as v2, with their originating generation.
 * Candidate event 8 carries 10 D1 bytes, i16 LE RSSI, then connectability
 * (0 unknown, 1 no, 2 yes). The candidate handle is in the link output. */
NL_API int32_t nl_ble_discovery_poll_v5(uint64_t* generation, int32_t* type, uint64_t* link, uint8_t* payload,
    int32_t capacity, int32_t* length, int32_t timeout_ms);

NL_API int32_t nl_lan_info(char* ipv4, int32_t ipv4_capacity, uint8_t* ssid, int32_t ssid_capacity);
NL_API int32_t nl_protect(const uint8_t* input, int32_t input_length, uint8_t* output, int32_t output_capacity);
NL_API int32_t nl_unprotect(const uint8_t* input, int32_t input_length, uint8_t* output, int32_t output_capacity);
NL_API int32_t nl_last_error(char* output, int32_t capacity);
NL_API void nl_shutdown();

/* 0 queries status, 1 starts/reuses, and 2 stops only with the owning token.
 * Active sharing returns the canonical private interface GUID when available.
 * On a discovery failure after start, token still reports the new ownership. */
NL_API int32_t nl_mobile_hotspot(uint32_t operation, uint64_t* token, uint32_t* active,
    uint8_t* guid, char* error, uint32_t capacity);
