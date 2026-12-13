#pragma once

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <map>
#include <span>
#include <vector>

namespace pt {
using Bytes = std::vector<uint8_t>;
using Fields = std::map<uint8_t, Bytes>;
using Adapter = std::array<uint8_t, 16>;
using Clock = std::chrono::steady_clock;
constexpr uint32_t abi = 0x00010002;
constexpr uint32_t headerSize = 40;
constexpr uint32_t frameLimit = 4096;

enum Kind : uint16_t {
    Query = 1, JoinSta, StartAp, FindGc, JoinGc, Answer, Cancel, Release, Recover, StaCheck, RecoverSta,
    Caps = 0x8001, Up, Found, ScanEnd, Ceremony, Done, Failed, Lost, Progress,
};
enum Tag : uint8_t {
    Ssid = 1, Pass, Aep, PairKind, Pin, Consent, Guid, Luid, IfIndex, Local,
    Remote, ErrorDomain, ErrorValue, Modes, Remaining, Target, Name, SystemPairing, FrequencyMhz, PhaseCode,
    StaAllowDisruption, StaRecoveryOutcome, StaUplinkChanged, StaAssociation,
};
enum GcPhase : uint8_t { OsPairing = 1, OsPairingFallback, Connected };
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
struct Frame {
    Kind kind;
    uint64_t id;
    uint64_t generation;
    uint64_t lease = 0;
    Status status = Ok;
    Fields fields = {};
};

inline uint64_t number(std::span<const uint8_t> bytes) {
    uint64_t value = 0;
    for (auto i = bytes.rbegin(); i != bytes.rend(); ++i) value = (value << 8) | *i;
    return value;
}

inline Bytes scalar(uint64_t value, size_t size = 4) {
    Bytes bytes(size);
    for (auto& b : bytes) {
        b = static_cast<uint8_t>(value);
        value >>= 8;
    }
    return bytes;
}

// The legacy WPA2 GO can operate on the 2.4 or 5 GHz band.
inline uint32_t legacyGroupFrequency(uint32_t channel) {
    if (channel >= 1 && channel <= 13) return 2407 + 5 * channel;
    if (channel == 14) return 2484;
    if (channel >= 32 && channel <= 177) return 5000 + 5 * channel;
    return 0;
}

inline bool validGroupFrequency(uint64_t mhz) {
    return (mhz >= 2412 && mhz <= 2472 && (mhz - 2407) % 5 == 0) || mhz == 2484 ||
        (mhz >= 5160 && mhz <= 5885 && mhz % 5 == 0);
}

inline bool strictSta(const Frame& frame) {
    return frame.kind == JoinSta && frame.fields.contains(Remote);
}

inline bool validUtf8(std::span<const uint8_t> bytes) {
    for (size_t i = 0; i < bytes.size();) {
        const uint8_t start = bytes[i++];
        if (start == 0) return false;
        if (start < 0x80) continue;
        const unsigned extra = start >= 0xf0 ? 3 : start >= 0xe0 ? 2 : start >= 0xc2 ? 1 : 0;
        if (!extra || start > 0xf4 || bytes.size() - i < extra) return false;
        uint32_t cp = start & ((1u << (6 - extra)) - 1);
        for (unsigned j = 0; j < extra; ++j) {
            const auto next = bytes[i++];
            if ((next & 0xc0) != 0x80) return false;
            cp = (cp << 6) | (next & 0x3f);
        }
        if (cp < std::array<uint32_t, 4>{0, 0x80, 0x800, 0x10000}[extra] ||
            cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) return false;
    }
    return true;
}

inline bool validRequestField(uint8_t tag, const Bytes& bytes) {
    const auto size = bytes.size();
    switch (tag) {
        case Ssid: return size >= 1 && size <= 32;
        case Pass: return size >= 8 && size <= 63 &&
            std::ranges::all_of(bytes, [](auto b) { return b >= 32 && b <= 126; });
        case Aep: return size >= 1 && size <= 1024 && validUtf8(bytes);
        case Pin: return size >= 4 && size <= 8 &&
            std::ranges::all_of(bytes, [](auto b) { return b >= '0' && b <= '9'; });
        case Consent: return size == 1 && bytes.front() <= 1;
        case SystemPairing: return size == 1 && bytes.front() == 1;
        case StaAllowDisruption: return size == 1 && bytes.front() == 1;
        case FrequencyMhz: return size == 4 && validGroupFrequency(number(bytes));
        case Remote: return size == 4 && bytes[0] > 0 && bytes[0] != 127 && bytes[0] < 224 &&
            !(bytes[0] == 169 && bytes[1] == 254);
        case Remaining: return size == 4 && number(bytes) > 0 && number(bytes) <= 60000;
        case Target: return size == 8 && number(bytes) > 0 && number(bytes) <= INT64_MAX;
        default: return false;
    }
}

inline Frame decodeRequest(std::span<const uint8_t> input) {
    if (input.size() > frameLimit) throw Error{TooLarge};
    if (input.size() < headerSize || number(input.first(4)) != input.size()) throw Error{Format};
    if (number(input.subspan(4, 2)) != (abi >> 16) || number(input.subspan(6, 2)) != (abi & 0xffff))
        throw Error{Version};
    if (number(input.subspan(10, 6)) != 0) throw Error{Format};
    const auto kind = static_cast<Kind>(number(input.subspan(8, 2)));
    Frame frame{kind, number(input.subspan(16, 8)), number(input.subspan(24, 8)), number(input.subspan(32, 8))};
    if (!frame.id || frame.id > INT64_MAX || !frame.generation || frame.generation > INT64_MAX ||
        frame.lease > INT64_MAX || ((kind == Release) != (frame.lease != 0))) throw Error{Format};
    uint8_t previous = 0;
    auto body = input.subspan(headerSize);
    while (!body.empty()) {
        if (body.size() < 3) throw Error{Format};
        const auto len = number(body.subspan(1, 2));
        const auto tag = body.front();
        if (tag <= previous || len > body.size() - 3) throw Error{Format};
        previous = tag;
        Bytes value(body.begin() + 3, body.begin() + 3 + len);
        if (!validRequestField(tag, value)) throw Error{Format};
        frame.fields.emplace(tag, std::move(value));
        body = body.subspan(3 + len);
    }
    const auto matches = [&](std::initializer_list<Tag> fields) {
        return frame.fields.size() == fields.size() &&
            std::ranges::all_of(fields, [&](auto tag) { return frame.fields.contains(tag); });
    };
    bool valid = false;
    switch (kind) {
        case Query: case Release: case Recover: case RecoverSta: valid = matches({}); break;
        case StaCheck: valid = matches({}) || matches({StaAllowDisruption}); break;
        case JoinSta: valid = matches({Ssid, Pass, Consent, Remaining}) ||
            matches({Ssid, Pass, Consent, Remaining, Remote, FrequencyMhz}) ||
            matches({Ssid, Pass, Consent, Remaining, Remote, FrequencyMhz, StaAllowDisruption}); break;
        case StartAp: valid = matches({Consent, Remaining}); break;
        case FindGc: valid = matches({Remaining}) || matches({Remaining, Ssid, Remote, FrequencyMhz}) ||
            matches({Remaining, Ssid, Remote, FrequencyMhz, Aep}); break;
        case JoinGc: valid = matches({Aep, Consent, Remaining}) ||
            matches({Aep, Consent, Remaining, SystemPairing}) ||
            matches({Consent, Remaining, SystemPairing, Ssid, Remote, FrequencyMhz}) ||
            matches({Consent, Remaining, SystemPairing, Ssid, Remote, FrequencyMhz, Aep}); break;
        case Answer: valid = matches({Consent, Target}) ||
            (matches({Pin, Consent, Target}) && number(frame.fields.at(Consent)) == 1); break;
        case Cancel: valid = matches({Target}); break;
        default: break;
    }
    if (!valid) throw Error{Format};
    if (strictSta(frame) || ((kind == JoinGc || kind == FindGc) && frame.fields.contains(Ssid))) {
        constexpr std::array<uint8_t, 7> direct{'D','I','R','E','C','T','-'};
        const auto& ssid = frame.fields.at(Ssid);
        if (ssid.size() < 9 || !std::ranges::equal(std::span(ssid).first(direct.size()), direct))
            throw Error{Format};
    }
    return frame;
}

inline Bytes encode(const Frame& frame) {
    Bytes result(4);
    auto append = [&](uint64_t value, size_t bytes) {
        auto data = scalar(value, bytes);
        result.insert(result.end(), data.begin(), data.end());
    };
    append(abi >> 16, 2);
    append(abi & 0xffff, 2);
    append(frame.kind, 2);
    append(0, 2);
    append(frame.status, 4);
    append(frame.id, 8);
    append(frame.generation, 8);
    append(frame.lease, 8);
    for (const auto& [tag, bytes] : frame.fields) {
        if (result.size() + 3 + bytes.size() > frameLimit) throw Error{TooLarge};
        append(tag, 1);
        append(bytes.size(), 2);
        result.insert(result.end(), bytes.begin(), bytes.end());
    }
    auto size = scalar(result.size());
    std::ranges::copy(size, result.begin());
    return result;
}

inline Frame event(const Frame& request, Kind kind, Fields fields = {}, uint64_t lease = 0) {
    return {kind, request.id, request.generation, lease, Ok, std::move(fields)};
}

inline Frame errorEvent(const Frame& request, Kind kind, Error error) {
    auto result = event(request, kind, {}, request.lease);
    result.status = error.status;
    if (error.domain) result.fields = {{ErrorDomain, scalar(error.domain, 1)}, {ErrorValue, scalar(error.native)}};
    return result;
}
}
