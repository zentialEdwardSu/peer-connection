#pragma once

#include "pt_wfd_types.hpp"
#include <chrono>
#include <optional>
#include <utility>
#include <string_view>

namespace pt {
enum class IntentType { Sta = 1, Gc = 2 };
enum class Phase { Prepared, Submitted, Owned, Rejected, Restoring, Relinquishing };

enum class StaOutcome : uint8_t { Restored = 1, PreviouslyDisconnected, UserOverride, RecoveryPending, RestoreFailed };
enum class StaAdmission : uint8_t { Idle = 1, Associated };
enum class StaAction { Wait, Complete, UserOverride, Disconnect, Restore, MissingProfile };
enum StaFailure : uint32_t {
    StaPendingJournal = 1, StaAdapterChanged, StaAssociationBusy, StaDisruptionDenied, StaOriginalUnsafe,
    StaTargetChanged, StaFrequencyMismatch, StaRouteChanged, StaRestorationUnconfirmed,
};

inline Error staError(Status status, StaFailure reason) { return {status, 7, reason}; }

struct StrictStaIntent {
    uint64_t luid;
    std::wstring previousSsid;
    std::wstring previousFingerprint;
    std::optional<bool> uplinkChanged;
};

struct Intent {
    IntentType type;
    std::wstring operation;
    std::wstring previous;
    std::wstring target;
    std::wstring identity;
    Phase phase = Phase::Submitted;
    std::optional<StrictStaIntent> strict;
};

enum class StaConnection { Unknown, Original, Disconnected, Owned, Other };

// An accepted WlanConnect only queues the request. The adapter may still be
// settling after a group disappears. Allow a single retry on stable idle.
inline bool retryStationRestore(StaAction action, StaConnection current, bool strict,
                                unsigned attempts, std::chrono::steady_clock::duration idle) {
    return strict && attempts == 1 && action == StaAction::Restore &&
        current == StaConnection::Disconnected && idle >= std::chrono::seconds(2);
}

inline StaAdmission staAdmission(StaConnection connection, bool allowDisruption, bool restorable) {
    if (connection == StaConnection::Disconnected) return StaAdmission::Idle;
    if (connection != StaConnection::Original) throw staError(Busy, StaAssociationBusy);
    if (!allowDisruption) throw staError(Approval, StaDisruptionDenied);
    if (!restorable) throw staError(Approval, StaOriginalUnsafe);
    return StaAdmission::Associated;
}

inline StaAction staAction(const Intent& intent, StaConnection connection, bool foreignSwitch,
                           bool settled, bool previousMatches) {
    // Plain STA records lack an association fingerprint. Do not infer ownership
    // from a disconnected adapter while their connection request is pending.
    if (!intent.strict) {
        if (intent.phase == Phase::Prepared || intent.phase == Phase::Rejected) return StaAction::Complete;
        if (intent.phase == Phase::Submitted &&
            (connection == StaConnection::Original || connection == StaConnection::Disconnected))
            return StaAction::Wait;
    }
    if (connection == StaConnection::Other) return StaAction::UserOverride;
    if (foreignSwitch || intent.phase == Phase::Relinquishing)
        return (connection == StaConnection::Owned || connection == StaConnection::Unknown)
            ? StaAction::Wait : StaAction::UserOverride;
    if (connection == StaConnection::Unknown) return StaAction::Wait;
    if (connection == StaConnection::Owned) {
        if (intent.previous.empty()) return StaAction::Disconnect;
        return previousMatches ? StaAction::Restore : StaAction::MissingProfile;
    }
    if (intent.phase == Phase::Submitted && !settled) return StaAction::Wait;
    if (connection == StaConnection::Original)
        return previousMatches ? StaAction::Complete : StaAction::UserOverride;
    if (intent.previous.empty()) return StaAction::Complete;
    if (intent.phase == Phase::Prepared) return StaAction::UserOverride;
    if (!settled) return StaAction::Wait;
    return previousMatches ? StaAction::Restore : StaAction::MissingProfile;
}

inline bool staSubnetContains(const Bytes& local, const Bytes& remote, unsigned prefix) {
    if (!directIpv4(local) || !directIpv4(remote) || local == remote ||
        prefix == 0 || prefix > 31) return false;
    auto ipv4 = [](const Bytes& ip) {
        return static_cast<uint32_t>(ip[0]) << 24 | static_cast<uint32_t>(ip[1]) << 16 |
               static_cast<uint32_t>(ip[2]) << 8 | ip[3];
    };
    const uint32_t host = UINT32_MAX >> prefix;
    const auto first = ipv4(local), second = ipv4(remote);
    if ((first & ~host) != (second & ~host)) return false;
    return prefix == 31 || ((first & host) && (second & host) && (first & host) != host && (second & host) != host);
}

inline bool staFreshAddress(std::optional<int64_t> baseline, int64_t creation) {
    return creation > 0 && (!baseline || creation > *baseline);
}
}
