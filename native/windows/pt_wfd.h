#ifndef PT_WFD_H
#define PT_WFD_H

#include <stdint.h>

#define PT_WFD_ABI_VERSION UINT32_C(0x00020000)

#if defined(NOTELINK_WINDOWS_EXPORTS)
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

/* Zero-initialize requests. A zero scalar or buffer length means absent, except
 * that consent zero denies an Answer. sta_uplink_changed uses 0 = absent,
 * 1 = unchanged and 2 = changed. GUID bytes are in RFC 4122 order. */
typedef struct pt_wfd_fields {
    uint64_t target, luid;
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

typedef struct pt_wfd_frame {
    uint32_t kind, status;
    uint64_t id, generation, lease;
    pt_wfd_fields fields;
} pt_wfd_frame;

PT_API uint32_t __cdecl pt_wfd_abi_version(void);
PT_API int32_t __cdecl pt_wfd_open(uint32_t abi, const uint8_t adapter_guid[16], uint64_t* ctx);
/* Both functions use caller-owned fixed-size storage for the duration of the
 * call. Return 0 on success. Immediate errors include timeout (6), closed (11),
 * concurrent poll (12), invalid input (14), stale request (15) and full queue
 * (21). Accepted operations report their terminal status through poll. */
PT_API int32_t __cdecl pt_wfd_submit_v2(uint64_t ctx, const pt_wfd_frame* request);
PT_API int32_t __cdecl pt_wfd_poll_v2(uint64_t ctx, uint32_t timeout_ms, pt_wfd_frame* out);
PT_API int32_t __cdecl pt_wfd_close(uint64_t ctx);

#ifdef __cplusplus
}
#endif
#endif
