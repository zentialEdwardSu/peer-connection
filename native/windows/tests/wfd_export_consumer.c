#include "pt_wfd.h"

#include <stdio.h>
#include <windows.h>

int wmain(int argc, wchar_t** argv) {
    if (argc != 2) return 1;
    HMODULE module = LoadLibraryExW(argv[1], NULL, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!module) {
        fprintf(stderr, "LoadLibraryExW failed (%lu)\n", GetLastError());
        return 2;
    }
    const char* symbols[] = {
        "nl_initialize", "nl_ble_supported_v2", "nl_ble_start_v2",
        "nl_ble_poll_v2", "nl_ble_notify_v2", "nl_ble_disconnect_v2", "nl_ble_stop_v2",
        "nl_ble_stop_confirmed_v3", "nl_ble_central_supported_v4", "nl_ble_scan_start_v4",
        "nl_ble_connect_v4", "nl_ble_write_v4", "nl_ble_central_stop_confirmed_v4",
        "nl_last_error", "nl_shutdown", "pt_wfd_abi_version", "pt_wfd_open", "pt_wfd_submit_v2",
        "pt_wfd_poll_v2", "pt_wfd_close"
    };
    for (size_t i = 0; i < sizeof(symbols) / sizeof(*symbols); ++i) {
        if (!GetProcAddress(module, symbols[i])) {
            fprintf(stderr, "Missing DLL export %s\n", symbols[i]);
            return 3;
        }
    }
    if (GetProcAddress(module, "pt_wfd_submit") || GetProcAddress(module, "pt_wfd_poll")) {
        fputs("Unexpected legacy Wi-Fi Direct DLL export\n", stderr);
        return 3;
    }
    typedef uint32_t (__cdecl *version_t)(void);
    typedef int32_t (__cdecl *open_t)(uint32_t, const uint8_t*, uint64_t*);
    typedef int32_t (__cdecl *submit_t)(uint64_t, const pt_wfd_frame*);
    typedef int32_t (__cdecl *poll_t)(uint64_t, uint32_t, pt_wfd_frame*);
    typedef int32_t (__cdecl *ble_stop_t)(void);
    version_t version = (version_t)GetProcAddress(module, "pt_wfd_abi_version");
    open_t open = (open_t)GetProcAddress(module, "pt_wfd_open");
    submit_t submit = (submit_t)GetProcAddress(module, "pt_wfd_submit_v2");
    poll_t poll = (poll_t)GetProcAddress(module, "pt_wfd_poll_v2");
    ble_stop_t ble_stop = (ble_stop_t)GetProcAddress(module, "nl_ble_stop_confirmed_v3");
    ble_stop_t central_stop = (ble_stop_t)GetProcAddress(module, "nl_ble_central_stop_confirmed_v4");
    uint8_t no_adapter[16] = {0};
    uint64_t handle = 99;
    if (version() != PT_WFD_ABI_VERSION || PT_WFD_ABI_VERSION != UINT32_C(0x00020000) ||
        open(UINT32_C(0x00010001), no_adapter, &handle) != 1 || handle != 0 ||
        open(UINT32_C(0x00010002), no_adapter, &handle) != 1 || handle != 0 ||
        open(version(), no_adapter, &handle) != 26 || handle != 0) return 4;
    pt_wfd_frame frame = {0};
    frame.kind = 1;
    frame.id = 1;
    frame.fields.aep.len = 1;
    if (submit(0, &frame) != 11 || poll(0, 0, &frame) != 11 || frame.kind != 0 || frame.id != 0 ||
        frame.fields.aep.len != 0) return 5;
    if (ble_stop() != 0 || ble_stop() != 0 || central_stop() != 0 || central_stop() != 0) return 6;
    FreeLibrary(module);
    puts("DLL C consumer and typed Wi-Fi Direct exports PASS");
    return 0;
}
