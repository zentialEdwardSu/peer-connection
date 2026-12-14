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
        "nl_last_error", "nl_shutdown", "pt_wfd_abi_version", "pt_wfd_open_v3", "pt_wfd_close_v3",
        "pt_wfd_capabilities", "pt_wfd_recover", "pt_wfd_recover_sta", "pt_wfd_refresh",
        "pt_wfd_release", "pt_wfd_abort_sta", "pt_wfd_sta_check", "pt_wfd_scan", "pt_wfd_join_sta",
        "pt_wfd_start_ap", "pt_wfd_join_gc"
    };
    for (size_t i = 0; i < sizeof(symbols) / sizeof(*symbols); ++i) {
        if (!GetProcAddress(module, symbols[i])) {
            fprintf(stderr, "Missing DLL export %s\n", symbols[i]);
            return 3;
        }
    }
    const char* legacy[] = {"pt_wfd_open", "pt_wfd_close", "pt_wfd_submit", "pt_wfd_poll",
                            "pt_wfd_submit_v2", "pt_wfd_poll_v2"};
    for (size_t i = 0; i < sizeof(legacy) / sizeof(*legacy); ++i) {
        if (GetProcAddress(module, legacy[i])) {
            fprintf(stderr, "Unexpected legacy DLL export %s\n", legacy[i]);
            return 3;
        }
    }
    typedef uint32_t (__cdecl *version_t)(void);
    typedef int32_t (__cdecl *open_t)(uint32_t, const uint8_t*, void**);
    typedef int32_t (__cdecl *capabilities_t)(void*, pt_wfd_fields*);
    typedef int32_t (__cdecl *ble_stop_t)(void);
    version_t version = (version_t)GetProcAddress(module, "pt_wfd_abi_version");
    open_t open = (open_t)GetProcAddress(module, "pt_wfd_open_v3");
    capabilities_t capabilities = (capabilities_t)GetProcAddress(module, "pt_wfd_capabilities");
    ble_stop_t ble_stop = (ble_stop_t)GetProcAddress(module, "nl_ble_stop_confirmed_v3");
    ble_stop_t central_stop = (ble_stop_t)GetProcAddress(module, "nl_ble_central_stop_confirmed_v4");
    uint8_t no_adapter[16] = {0};
    if (version() != PT_WFD_ABI_VERSION || PT_WFD_ABI_VERSION != UINT32_C(0x00030000)) return 4;
    const uint32_t old_versions[] = {0x00010001, 0x00010002, 0x00020000};
    for (size_t i = 0; i < sizeof(old_versions) / sizeof(*old_versions); ++i) {
        void* handle = no_adapter;
        if (open(old_versions[i], no_adapter, &handle) != 1 || handle != NULL) return 4;
    }
    void* handle = no_adapter;
    if (open(version(), no_adapter, &handle) != 26 || handle != NULL) return 4;
    pt_wfd_fields out = {0};
    out.modes = 99;
    out.aep.len = 1;
    if (capabilities(NULL, &out) != 14 || out.modes != 0 || out.aep.len != 0) return 5;
    if (ble_stop() != 0 || ble_stop() != 0 || central_stop() != 0 || central_stop() != 0) return 6;
    FreeLibrary(module);
    puts("DLL C consumer and typed Wi-Fi Direct exports PASS");
    return 0;
}
