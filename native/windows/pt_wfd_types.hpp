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
#include <vector>

namespace pt {
using Bytes = std::vector<uint8_t>;
using Fields = pt_wfd_fields;
using Adapter = std::array<uint8_t, 16>;
using Clock = std::chrono::steady_clock;
constexpr uint32_t abi = PT_WFD_ABI_VERSION;
static_assert(sizeof(Fields) == 2288 && alignof(Fields) == 8 && offsetof(Fields, aep) == 180);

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

}
