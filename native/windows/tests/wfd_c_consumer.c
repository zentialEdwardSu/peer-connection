#include "pt_wfd.h"

#include <string.h>
#include <windows.h>

int wfd_c_read_query(const uint8_t* bytes, uint32_t count) {
    const uint8_t golden[40] = {40, 0, 0, 0, 1, 0, 2, 0, 1, 0, 0, 0, 0, 0, 0, 0,
        1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0};
    return count == sizeof(golden) && memcmp(bytes, golden, sizeof(golden)) == 0;
}

void wfd_c_write_caps(uint8_t out[47]) {
    const uint8_t golden[47] = {47, 0, 0, 0, 1, 0, 2, 0, 1, 0x80, 0, 0, 0, 0, 0, 0,
        1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 14, 4, 0, 11, 0, 0, 0};
    memcpy(out, golden, sizeof(golden));
}
