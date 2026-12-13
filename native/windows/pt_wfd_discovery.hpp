#pragma once

#include "pt_wfd_protocol.hpp"
#include <optional>
#include <set>
#include <string>
#include <utility>

namespace pt {
using DeviceAddress = std::array<uint8_t, 6>;
enum GcDiagnostic : uint32_t { CorrelationMissing = 1, CorrelationAmbiguous, FrequencyUnavailable,
    FrequencyMismatch, RemoteMismatch, UplinkChanged };
inline Error gcError(Status status, GcDiagnostic reason) { return {status, 6, reason}; }

inline std::optional<DeviceAddress> deviceAddress(std::span<const uint8_t> raw) {
    if (raw.size() != 6 || raw[0] & 1 || std::ranges::all_of(raw, [](auto b) { return b == 0; })) return {};
    DeviceAddress value{};
    std::ranges::copy(raw, value.begin());
    if (value == DeviceAddress{2, 0, 0, 0, 0, 0}) return {};
    return value;
}

inline std::optional<DeviceAddress> deviceAddress(std::wstring_view text) {
    if (text.size() != 12 && text.size() != 17) return {};
    const auto digit = [](wchar_t c) {
        if (c >= L'0' && c <= L'9') return int(c - L'0');
        if (c >= L'a' && c <= L'f') return int(c - L'a' + 10);
        if (c >= L'A' && c <= L'F') return int(c - L'A' + 10);
        return -1;
    };
    DeviceAddress raw{};
    const bool separated = text.size() == 17;
    const auto separator = separated ? text[2] : L'\0';
    if (separated && separator != L':' && separator != L'-') return {};
    for (size_t i = 0; i < raw.size(); ++i) {
        const auto offset = i * (separated ? 3 : 2);
        if (separated && i && text[offset - 1] != separator) return {};
        const int high = digit(text[offset]), low = digit(text[offset + 1]);
        if (high < 0 || low < 0) return {};
        raw[i] = static_cast<uint8_t>((high << 4) | low);
    }
    return deviceAddress(raw);
}

struct P2pDiscovery {
    std::optional<DeviceAddress> address;
    std::optional<Bytes> groupSsid;
    uint32_t frequency = 0;
};

inline std::optional<P2pDiscovery> parseDiscovery(std::span<const uint8_t> ies) {
    if (ies.size() > 4096) return {};
    P2pDiscovery result;
    Bytes attributes;
    constexpr Bytes::value_type oui[]{0x50, 0x6f, 0x9a, 9};
    while (!ies.empty()) {
        if (ies.size() < 2 || ies[1] > ies.size() - 2) return {};
        const auto type = ies[0];
        const auto value = ies.subspan(2, ies[1]);
        ies = ies.subspan(2 + value.size());
        if (type == 221 && value.size() >= 4 && std::ranges::equal(value.first(4), oui))
            attributes.insert(attributes.end(), value.begin() + 4, value.end());
        if ((type == 3 && value.size() == 1) || (type == 61 && value.size() == 22)) {
            const auto frequency = legacyGroupFrequency(value[0]);
            if (!frequency || (result.frequency && result.frequency != frequency)) return {};
            result.frequency = frequency;
        } else if (type == 3 || type == 61) {
            return {};
        }
    }
    std::array<bool, 3> seen{};
    for (std::span<const uint8_t> attrs(attributes); !attrs.empty();) {
        if (attrs.size() < 3) return {};
        const auto type = attrs[0];
        const auto size = number(attrs.subspan(1, 2));
        if (size > attrs.size() - 3) return {};
        const auto value = attrs.subspan(3, static_cast<size_t>(size));
        attrs = attrs.subspan(3 + static_cast<size_t>(size));
        if (type != 3 && type != 13 && type != 15) continue;
        const auto slot = type == 3 ? 0 : type == 13 ? 1 : 2;
        if (std::exchange(seen[slot], true) || size < 6) return {};
        if (type == 3 && size != 6) return {};
        if (type == 13) {
            if (size < 17 || size < 17u + 8u * value[16]) return {};
            auto wps = value.subspan(17u + 8u * value[16]);
            while (!wps.empty()) {
                if (wps.size() < 4) return {};
                const auto len = size_t(wps[2]) * 256 + wps[3];
                if (len > wps.size() - 4) return {};
                wps = wps.subspan(4 + len);
            }
        }
        if (type == 15) {
            if (size < 7 || size > 38) return {};
            result.groupSsid.emplace(value.begin() + 6, value.end());
        }
        const auto address = deviceAddress(value.first(6));
        if (!address || (result.address && result.address != address)) return {};
        result.address = address;
    }
    return result;
}

inline std::wstring uniqueAep(const std::map<std::wstring, DeviceAddress>& endpoints,
                              const std::set<DeviceAddress>& observed) {
    if (observed.size() > 1) throw gcError(Endpoint, CorrelationAmbiguous);
    std::wstring selected;
    for (const auto& [id, address] : endpoints) {
        if (!observed.contains(address)) continue;
        if (!selected.empty()) throw gcError(Endpoint, CorrelationAmbiguous);
        selected = id;
    }
    if (selected.empty()) throw gcError(Endpoint, CorrelationMissing);
    return selected;
}
}
