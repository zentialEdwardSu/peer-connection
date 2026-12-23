#ifndef PT_WFD_H
#define PT_WFD_H

#include <stdint.h>

#define PT_WFD_ABI_VERSION UINT32_C(0x00030000)

#if defined(PEER_CONNECTION_WINDOWS_EXPORTS)
#define PT_API __declspec(dllexport)
#else
#define PT_API __declspec(dllimport)
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef struct { uint32_t len; uint8_t data[32]; } pt_wfd_ssid;
typedef struct { uint32_t len; uint8_t data[63]; } pt_wfd_pass;
typedef struct { uint32_t len; uint8_t data[1024]; } pt_wfd_aep;
typedef struct { uint32_t len; uint8_t data[1024]; } pt_wfd_name;
typedef struct { uint32_t len; uint8_t data[8]; } pt_wfd_pin;
typedef struct { uint32_t len; uint8_t data[16]; } pt_wfd_address;

/* Zero-initialize input and use separate input/output objects. A zero scalar or
 * buffer length means absent. sta_uplink_changed uses 0 = absent, 1 = unchanged
 * and 2 = changed. GUID bytes are in RFC 4122 order. */
typedef struct pt_wfd_fields {
    uint64_t luid;
    uint32_t if_index, frequency_mhz, remaining_ms, modes, error_domain, error_value;
    uint32_t pair_kind, consent, system_pairing, sta_allow_disruption;
    uint32_t sta_recovery_outcome, sta_uplink_changed, sta_association;
    uint8_t guid[16];
    pt_wfd_ssid ssid;
    pt_wfd_pass pass;
    pt_wfd_aep aep;
    pt_wfd_name name;
    pt_wfd_pin pin;
    pt_wfd_address local, remote;
} pt_wfd_fields;

/* Callbacks are synchronous and receive borrowed arguments valid for their
 * duration. They must not call into the same handle. check and found return 0
 * to continue. pair returns 0 to accept or 7 to deny and may fill the PIN only
 * for pair_kind 3. A callback can return 6 for timeout or 11 for cancellation. */
typedef struct pt_wfd_callbacks {
    void* user;
    int32_t (__cdecl *check)(void* user);
    int32_t (__cdecl *found)(void* user, const pt_wfd_fields* fields);
    int32_t (__cdecl *pair)(void* user, const pt_wfd_fields* fields, pt_wfd_pin* pin);
} pt_wfd_callbacks;

PT_API uint32_t __cdecl pt_wfd_abi_version(void);
/* Open, subsequent operations and close all run on the same MTA thread. Close
 * consumes the handle even if it reports a cleanup error. */
PT_API int32_t __cdecl pt_wfd_open_v3(uint32_t abi, const uint8_t adapter_guid[16], void** out);
PT_API int32_t __cdecl pt_wfd_close_v3(void* platform);

/* These operations return their terminal status directly. Output is cleared
 * before use and may include native error details and WLAN recovery evidence. */
PT_API int32_t __cdecl pt_wfd_capabilities(void* platform, pt_wfd_fields* out);
PT_API int32_t __cdecl pt_wfd_recover(void* platform, pt_wfd_fields* out);
PT_API int32_t __cdecl pt_wfd_recover_sta(void* platform, pt_wfd_fields* out);
PT_API int32_t __cdecl pt_wfd_refresh(void* platform, pt_wfd_fields* out);
PT_API int32_t __cdecl pt_wfd_release(void* platform, pt_wfd_fields* out);
PT_API int32_t __cdecl pt_wfd_abort_sta(void* platform, pt_wfd_fields* out);
PT_API int32_t __cdecl pt_wfd_sta_check(void* platform, uint32_t allow_disruption, pt_wfd_fields* out);

PT_API int32_t __cdecl pt_wfd_scan(void* platform, const pt_wfd_fields* in,
                                 const pt_wfd_callbacks* cb, pt_wfd_fields* out);
PT_API int32_t __cdecl pt_wfd_join_sta(void* platform, const pt_wfd_fields* in,
                                     const pt_wfd_callbacks* cb, pt_wfd_fields* out);
PT_API int32_t __cdecl pt_wfd_start_ap(void* platform, const pt_wfd_fields* in,
                                     const pt_wfd_callbacks* cb, pt_wfd_fields* out);
PT_API int32_t __cdecl pt_wfd_join_gc(void* platform, const pt_wfd_fields* in,
                                    const pt_wfd_callbacks* cb, pt_wfd_fields* out);

#ifdef __cplusplus
}
#endif
#endif
