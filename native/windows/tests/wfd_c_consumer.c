#include "pt_wfd.h"

#include <stddef.h>

#define ABI_CHECK(name, condition) typedef char check_##name[(condition) ? 1 : -1]
#define ABI_OFFSET(type, field, offset) ABI_CHECK(type##_##field, offsetof(type, field) == offset)
#define ABI_BUFFER(type, capacity, size) \
    ABI_CHECK(type##_size, sizeof(type) == size); \
    ABI_CHECK(type##_capacity, sizeof(((type*)0)->data) == capacity); \
    ABI_OFFSET(type, len, 0); \
    ABI_OFFSET(type, data, 4)

ABI_BUFFER(pt_wfd_ssid, 32, 36);
ABI_BUFFER(pt_wfd_pass, 63, 68);
ABI_BUFFER(pt_wfd_aep, 1024, 1028);
ABI_BUFFER(pt_wfd_name, 1024, 1028);
ABI_BUFFER(pt_wfd_pin, 8, 12);
ABI_BUFFER(pt_wfd_address, 16, 20);
ABI_CHECK(fields_size, sizeof(pt_wfd_fields) == 2288);
ABI_OFFSET(pt_wfd_fields, luid, 0);
ABI_OFFSET(pt_wfd_fields, if_index, 8);
ABI_OFFSET(pt_wfd_fields, frequency_mhz, 12);
ABI_OFFSET(pt_wfd_fields, remaining_ms, 16);
ABI_OFFSET(pt_wfd_fields, modes, 20);
ABI_OFFSET(pt_wfd_fields, error_domain, 24);
ABI_OFFSET(pt_wfd_fields, error_value, 28);
ABI_OFFSET(pt_wfd_fields, pair_kind, 32);
ABI_OFFSET(pt_wfd_fields, consent, 36);
ABI_OFFSET(pt_wfd_fields, system_pairing, 40);
ABI_OFFSET(pt_wfd_fields, sta_allow_disruption, 44);
ABI_OFFSET(pt_wfd_fields, sta_recovery_outcome, 48);
ABI_OFFSET(pt_wfd_fields, sta_uplink_changed, 52);
ABI_OFFSET(pt_wfd_fields, sta_association, 56);
ABI_OFFSET(pt_wfd_fields, guid, 60);
ABI_OFFSET(pt_wfd_fields, ssid, 76);
ABI_OFFSET(pt_wfd_fields, pass, 112);
ABI_OFFSET(pt_wfd_fields, aep, 180);
ABI_OFFSET(pt_wfd_fields, name, 1208);
ABI_OFFSET(pt_wfd_fields, pin, 2236);
ABI_OFFSET(pt_wfd_fields, local, 2248);
ABI_OFFSET(pt_wfd_fields, remote, 2268);
typedef struct { uint8_t prefix; pt_wfd_fields value; } fields_alignment;
ABI_OFFSET(fields_alignment, value, 8);
ABI_CHECK(callbacks_size, sizeof(pt_wfd_callbacks) == 4 * sizeof(void*));
ABI_OFFSET(pt_wfd_callbacks, user, 0);
ABI_OFFSET(pt_wfd_callbacks, check, sizeof(void*));
ABI_OFFSET(pt_wfd_callbacks, found, 2 * sizeof(void*));
ABI_OFFSET(pt_wfd_callbacks, pair, 3 * sizeof(void*));

int wfd_c_read_capabilities(void* session) {
    pt_wfd_fields out = {0};
    out.aep.len = 1;
    return pt_wfd_capabilities(session, &out) == 0 && out.modes == 11 && out.aep.len == 0;
}
