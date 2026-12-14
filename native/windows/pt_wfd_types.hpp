#pragma once

#include "pt_wfd.h"
#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <initializer_list>
#include <ranges>
#include <span>
#include <string_view>
#include <tuple>
#include <vector>

namespace pt {
using Bytes = std::vector<uint8_t>;
using Fields = pt_wfd_fields;
using Frame = pt_wfd_frame;
using Adapter = std::array<uint8_t, 16>;
using Clock = std::chrono::steady_clock;
constexpr uint32_t abi = PT_WFD_ABI_VERSION;
static_assert(sizeof(Fields) == 2296 && sizeof(Frame) == 2328 && offsetof(Frame, fields) == 32);

enum Kind : uint32_t {
    Query = 1, JoinSta, StartAp, FindGc, JoinGc, Answer, Cancel, Release, Recover, StaCheck, RecoverSta,
    Caps = 0x8001, Up, Found, ScanEnd, Ceremony, Done, Failed, Lost,
};
enum Status : uint32_t {
    Ok = 0, Version = 1, Unsupported = 2, Endpoint = 3, InvalidSsid = 5, Timeout = 6,
    Denied = 7, Unreachable = 8, Auth = 9, Cancelled = 11, Busy = 12, Internal = 13,
    Format = 14, Stale = 15, TooLarge = 18, GroupLost = 20, Quota = 21, Approval = 24, Interface = 26,
};
struct Error {
    Status status;
    uint8_t domain = 0;
    uint32_t native = 0;
};

template<class Buffer> std::span<const uint8_t> bytes(const Buffer& value) {
    return std::span(value.data).first(value.len);
}

template<class Buffer> std::string_view text(const Buffer& value) {
    return {reinterpret_cast<const char*>(value.data), value.len};
}

template<class Buffer> void setBuffer(Buffer& out, const std::ranges::sized_range auto& value) {
    if (std::ranges::size(value) > std::size(out.data)) throw Error{TooLarge};
    out.len = static_cast<uint32_t>(std::ranges::size(value));
    std::ranges::transform(value, out.data, [](auto byte) { return static_cast<uint8_t>(byte); });
}

template<class Buffer> Buffer buffer(const std::ranges::sized_range auto& value) {
    Buffer result{};
    setBuffer(result, value);
    return result;
}

template<class Buffer> Buffer buffer(std::initializer_list<uint8_t> value) {
    return buffer<Buffer>(std::span(value));
}

inline Frame frame(Kind kind, uint64_t id, uint64_t generation, uint64_t lease = 0,
                   Status status = Ok, const Fields& fields = {}) {
    return {kind, status, id, generation, lease, fields};
}

inline bool sameFrame(const Frame& a, const Frame& b) {
    const auto key = [](const Frame& f) {
        const auto& v = f.fields;
        return std::tie(f.kind, f.status, f.id, f.generation, f.lease, v.target, v.luid, v.if_index,
            v.frequency_mhz, v.remaining_ms, v.modes, v.error_domain, v.error_value, v.pair_kind,
            v.consent, v.system_pairing, v.sta_allow_disruption, v.sta_recovery_outcome,
            v.sta_uplink_changed, v.sta_association);
    };
    const auto equal = [](const auto& x, const auto& y) { return std::ranges::equal(bytes(x), bytes(y)); };
    const auto& x = a.fields;
    const auto& y = b.fields;
    return key(a) == key(b) && std::ranges::equal(x.guid, y.guid) && equal(x.ssid, y.ssid) &&
        equal(x.pass, y.pass) && equal(x.aep, y.aep) && equal(x.name, y.name) && equal(x.pin, y.pin) &&
        equal(x.local, y.local) && equal(x.remote, y.remote);
}

// The legacy WPA2 GO can operate on the 2.4 or 5 GHz band.
inline uint32_t legacyGroupFrequency(uint32_t channel) {
    if (channel >= 1 && channel <= 13) return 2407 + 5 * channel;
    if (channel == 14) return 2484;
    if (channel >= 32 && channel <= 177) return 5000 + 5 * channel;
    return 0;
}

inline bool validGroupFrequency(uint32_t mhz) {
    return (mhz >= 2412 && mhz <= 2472 && (mhz - 2407) % 5 == 0) || mhz == 2484 ||
        (mhz >= 5160 && mhz <= 5885 && mhz % 5 == 0);
}

inline bool directIpv4(std::span<const uint8_t> address) {
    return address.size() == 4 && address[0] && address[0] != 127 && address[0] < 224 &&
        (address[0] != 169 || address[1] != 254);
}

inline bool strictSta(const Frame& request) {
    return request.kind == JoinSta && request.fields.remote.len != 0;
}

inline Frame event(const Frame& request, Kind kind, const Fields& fields = {}, uint64_t lease = 0) {
    return frame(kind, request.id, request.generation, lease, Ok, fields);
}

inline Frame errorEvent(const Frame& request, Kind kind, Error error) {
    return frame(kind, request.id, request.generation, request.lease, error.status,
        {.error_domain = error.domain, .error_value = error.domain ? error.native : 0});
}
}
