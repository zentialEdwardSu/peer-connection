#pragma once

#include <winrt/base.h>
#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace nl_ble {
using discovery_hint = std::array<uint8_t, 10>;
constexpr uint32_t discovery_prefix1 = 0xd36f7a91;
constexpr uint16_t discovery_prefix2 = 0x9452;

inline std::optional<discovery_hint> decode_discovery_hint(std::span<const uint8_t> bytes) {
    if (bytes.size() != discovery_hint{}.size()) return std::nullopt;
    const auto version = bytes[0];
    if (version != 0xd1 && version != 0xd2 && version != 0xd3 && version != 0xd4) return std::nullopt;
    if (version == 0xd4 && ((bytes[1] & 0x90) != 0x10 ||
            ((bytes[1] & 0x40) && (bytes[1] & 0x22)) ||
            ((bytes[1] & 0x20) && !(bytes[1] & 0x02)))) return std::nullopt;
    if (version == 0xd3 && (bytes[1] & 0x92) != 0x92) return std::nullopt;
    if (version == 0xd2 && (bytes[1] & 0x20) && (bytes[1] & 0x12) != 0x12) return std::nullopt;
    const uint8_t reserved = version == 0xd2 ? 0xc0 : (version == 0xd1 ? 0x80 : 0);
    if ((bytes[1] & reserved) || !(bytes[1] & 0x0c) ||
        std::ranges::none_of(bytes.subspan(2, 4), [](uint8_t byte) { return byte != 0; })) {
        return std::nullopt;
    }
    discovery_hint hint{};
    std::ranges::copy(bytes, hint.begin());
    return hint;
}

inline winrt::guid discovery_uuid(discovery_hint const& hint) {
    return {discovery_prefix1, discovery_prefix2, static_cast<uint16_t>((hint[0] << 8) | hint[1]),
        {hint[2], hint[3], hint[4], hint[5], hint[6], hint[7], hint[8], hint[9]}};
}

inline std::optional<discovery_hint> discovery_from_uuid(winrt::guid const& uuid) {
    if (uuid.Data1 != discovery_prefix1 || uuid.Data2 != discovery_prefix2) return std::nullopt;
    discovery_hint hint{static_cast<uint8_t>(uuid.Data3 >> 8), static_cast<uint8_t>(uuid.Data3)};
    std::ranges::copy(uuid.Data4, hint.begin() + 2);
    return decode_discovery_hint(hint);
}

inline std::optional<discovery_hint> discovery_from_ad_uuid(std::span<const uint8_t, 16> bytes) {
    constexpr std::array<uint8_t, 6> prefix{0x52, 0x94, 0x91, 0x7a, 0x6f, 0xd3};
    if (!std::ranges::equal(bytes.last<6>(), prefix)) return std::nullopt;
    discovery_hint hint{};
    std::ranges::reverse_copy(bytes.first<10>(), hint.begin());
    return decode_discovery_hint(hint);
}

enum class connectability : uint8_t { unknown, no, yes };
struct discovery_metadata {
    discovery_hint hint;
    int16_t rssi;
    connectability connectable;
    std::vector<uint8_t> name;

    std::vector<uint8_t> encode() const {
        const auto signal = static_cast<uint16_t>(rssi);
        std::vector<uint8_t> result(hint.begin(), hint.end());
        result.insert(result.end(), {static_cast<uint8_t>(signal), static_cast<uint8_t>(signal >> 8),
            static_cast<uint8_t>(connectable)});
        result.insert(result.end(), name.begin(), name.end());
        return result;
    }
};

// Both the latest metadata and the service selected by a caller are guarded by the Central mutex.
template<class Address>
class discovery_candidates {
public:
    using clock = std::chrono::steady_clock;
    static constexpr auto lifetime = std::chrono::seconds(15);
    static constexpr auto refresh = std::chrono::seconds(2);
    static constexpr size_t limit = 32;

    struct selection {
        Address address;
        discovery_hint hint;
    };

    template<class Allocate>
    std::optional<std::pair<uint64_t, discovery_metadata>> observe(Address address, discovery_metadata value,
            clock::time_point now, Allocate allocate) {
        std::erase_if(entries_, [now](auto const& item) { return now - item.seen >= lifetime; });
        auto existing = std::ranges::find(entries_, address, &entry::address);
        if (existing == entries_.end()) {
            if (entries_.size() == limit) return std::nullopt;
            const auto id = allocate();
            entries_.push_back({id, address, value, now, now});
            return {{id, value}};
        }

        // A scan response may carry the matching UUID without a connectability flag.
        // Copy that flag only within the same advertised service incarnation.
        if (existing->data.hint == value.hint && value.connectable == connectability::unknown) {
            value.connectable = existing->data.connectable;
        }
        if (existing->data.hint == value.hint && value.name.empty()) value.name = existing->data.name;
        const bool changed = existing->data.hint != value.hint || existing->data.connectable != value.connectable ||
            existing->data.name != value.name;
        existing->data = value;
        existing->seen = now;
        if (!changed && now - existing->reported < refresh) return std::nullopt;
        existing->reported = now;
        return {{existing->id, value}};
    }

    std::optional<selection> select(uint64_t id, discovery_hint const& expected, clock::time_point now) {
        const auto found = std::ranges::find(entries_, id, &entry::id);
        if (found == entries_.end() || now - found->seen >= lifetime || found->data.hint != expected ||
            found->data.connectable == connectability::no) return std::nullopt;
        selection selected{found->address, found->data.hint};
        entries_.clear();
        return selected;
    }

private:
    struct entry {
        uint64_t id;
        Address address;
        discovery_metadata data;
        clock::time_point reported;
        clock::time_point seen;
    };
    std::vector<entry> entries_;
};
}
