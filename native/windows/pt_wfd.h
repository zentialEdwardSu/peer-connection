#ifndef PT_WFD_H
#define PT_WFD_H

#include <stdint.h>

#if defined(NOTELINK_WINDOWS_EXPORTS)
#define PT_API __declspec(dllexport)
#else
#define PT_API __declspec(dllimport)
#endif

#ifdef __cplusplus
extern "C" {
#endif

PT_API uint32_t __cdecl pt_wfd_abi_version(void);
PT_API int32_t __cdecl pt_wfd_open(uint32_t abi, const uint8_t adapter_guid[16], uint64_t* ctx);
PT_API int32_t __cdecl pt_wfd_submit(uint64_t ctx, const uint8_t* request, uint32_t bytes);
PT_API int32_t __cdecl pt_wfd_poll(uint64_t ctx, uint32_t timeout_ms, uint8_t* out,
                                 uint32_t capacity, uint32_t* used_or_needed);
PT_API int32_t __cdecl pt_wfd_close(uint64_t ctx);

#ifdef __cplusplus
}
#endif
#endif
