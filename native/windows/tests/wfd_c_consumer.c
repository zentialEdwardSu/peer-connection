#include "pt_wfd.h"

#include <stddef.h>
#include <string.h>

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
ABI_CHECK(fields_size, sizeof(pt_wfd_fields) == 2296);
ABI_OFFSET(pt_wfd_fields, target, 0);
ABI_OFFSET(pt_wfd_fields, luid, 8);
ABI_OFFSET(pt_wfd_fields, if_index, 16);
ABI_OFFSET(pt_wfd_fields, frequency_mhz, 20);
ABI_OFFSET(pt_wfd_fields, remaining_ms, 24);
ABI_OFFSET(pt_wfd_fields, modes, 28);
ABI_OFFSET(pt_wfd_fields, error_domain, 32);
ABI_OFFSET(pt_wfd_fields, error_value, 36);
ABI_OFFSET(pt_wfd_fields, pair_kind, 40);
ABI_OFFSET(pt_wfd_fields, consent, 44);
ABI_OFFSET(pt_wfd_fields, system_pairing, 48);
ABI_OFFSET(pt_wfd_fields, sta_allow_disruption, 52);
ABI_OFFSET(pt_wfd_fields, sta_recovery_outcome, 56);
ABI_OFFSET(pt_wfd_fields, sta_uplink_changed, 60);
ABI_OFFSET(pt_wfd_fields, sta_association, 64);
ABI_OFFSET(pt_wfd_fields, guid, 68);
ABI_OFFSET(pt_wfd_fields, ssid, 84);
ABI_OFFSET(pt_wfd_fields, pass, 120);
ABI_OFFSET(pt_wfd_fields, aep, 188);
ABI_OFFSET(pt_wfd_fields, name, 1216);
ABI_OFFSET(pt_wfd_fields, pin, 2244);
ABI_OFFSET(pt_wfd_fields, local, 2256);
ABI_OFFSET(pt_wfd_fields, remote, 2276);
ABI_CHECK(frame_size, sizeof(pt_wfd_frame) == 2328);
ABI_OFFSET(pt_wfd_frame, kind, 0);
ABI_OFFSET(pt_wfd_frame, status, 4);
ABI_OFFSET(pt_wfd_frame, id, 8);
ABI_OFFSET(pt_wfd_frame, generation, 16);
ABI_OFFSET(pt_wfd_frame, lease, 24);
ABI_OFFSET(pt_wfd_frame, fields, 32);
typedef struct { uint8_t prefix; pt_wfd_fields value; } fields_alignment;
typedef struct { uint8_t prefix; pt_wfd_frame value; } frame_alignment;
ABI_OFFSET(fields_alignment, value, 8);
ABI_OFFSET(frame_alignment, value, 8);

int wfd_c_submit_query(uint64_t session, const pt_wfd_frame* request) {
    return request->kind == 1 && request->status == 0 && request->id == 1 &&
        request->generation == 1 && request->lease == 0 && request->fields.target == 0 &&
        request->fields.aep.len == 0 && pt_wfd_submit_v2(session, request) == 0;
}

void wfd_c_write_caps(pt_wfd_frame* out) {
    memset(out, 0, sizeof(*out));
    out->kind = 0x8001;
    out->id = 1;
    out->generation = 1;
    out->fields.modes = 11;
}
