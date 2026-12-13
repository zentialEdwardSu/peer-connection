#pragma once

#include "pt_wfd_protocol.hpp"
#include <optional>
#include <utility>
#include <string_view>

namespace pt {
enum class StaRecovery { NoChange, Retry, Disconnect, Restore, MissingProfile };
enum class IntentType { Sta = 1, Gc = 2 };
enum class Phase { Prepared, Submitted, Owned, Rejected, Restoring, Relinquishing };

enum class StaOutcome : uint8_t { Restored = 1, PreviouslyDisconnected, UserOverride, RecoveryPending, RestoreFailed };
enum class StaAdmission : uint8_t { Idle = 1, Associated };
enum class StrictStaAction { Wait, Complete, UserOverride, Disconnect, Restore, MissingProfile };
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

inline StaAdmission staAdmission(StaConnection connection, bool allowDisruption, bool restorable) {
    if (connection == StaConnection::Disconnected) return StaAdmission::Idle;
    if (connection != StaConnection::Original) throw staError(Busy, StaAssociationBusy);
    if (!allowDisruption) throw staError(Approval, StaDisruptionDenied);
    if (!restorable) throw staError(Approval, StaOriginalUnsafe);
    return StaAdmission::Associated;
}

inline StrictStaAction strictStaAction(const Intent& intent, StaConnection connection, bool foreignSwitch,
                                      bool settled, bool previousMatches) {
    if (connection == StaConnection::Other) return StrictStaAction::UserOverride;
    if (foreignSwitch || intent.phase == Phase::Relinquishing)
        return (connection == StaConnection::Owned || connection == StaConnection::Unknown)
            ? StrictStaAction::Wait : StrictStaAction::UserOverride;
    if (connection == StaConnection::Unknown) return StrictStaAction::Wait;
    if (connection == StaConnection::Owned) {
        if (intent.previous.empty()) return StrictStaAction::Disconnect;
        return previousMatches ? StrictStaAction::Restore : StrictStaAction::MissingProfile;
    }
    if (intent.phase == Phase::Submitted && !settled) return StrictStaAction::Wait;
    if (connection == StaConnection::Original || intent.previous.empty()) return StrictStaAction::Complete;
    if (intent.phase == Phase::Prepared) return StrictStaAction::UserOverride;
    if (!settled) return StrictStaAction::Wait;
    return previousMatches ? StrictStaAction::Restore : StrictStaAction::MissingProfile;
}

inline bool staSubnetContains(const Bytes& local, const Bytes& remote, unsigned prefix) {
    if (!validRequestField(Remote, local) || !validRequestField(Remote, remote) || local == remote ||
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

inline StaRecovery staRecovery(Phase phase, StaConnection connection, std::wstring_view previous,
                               bool previousExists) {
    if (phase == Phase::Prepared || phase == Phase::Rejected) return StaRecovery::NoChange;
    if (connection == StaConnection::Unknown) return StaRecovery::Retry;
    if (connection == StaConnection::Other) return StaRecovery::NoChange;
    if (connection == StaConnection::Original)
        return phase == Phase::Submitted ? StaRecovery::Retry : StaRecovery::NoChange;
    if (connection == StaConnection::Disconnected) {
        if (phase == Phase::Submitted) return StaRecovery::Retry;
        if (previous.empty()) return StaRecovery::NoChange;
    } else if (previous.empty()) {
        return StaRecovery::Disconnect;
    }
    return previousExists ? StaRecovery::Restore : StaRecovery::MissingProfile;
}

// The accepted request is not a confirmed OS association. Drive the transition with a correlated
// completion and a fresh adapter/DHCP observation.
template<class Checkpoint, class Stage, class Issue, class Status, class Address, class Pause>
auto joinStaIntent(Checkpoint checkpoint, Stage stage, Issue issue, Status status, Address address, Pause pause) {
    checkpoint();
    stage(Phase::Submitted);
    issue();
    for (;;) {
        checkpoint();
        const auto reason = status();
        if (reason && *reason != 0) {
            stage(Phase::Rejected);
            throw Error{Unreachable, 3, *reason};
        }
        if (reason) {
            if (auto fields = address()) {
                stage(Phase::Owned);
                return std::move(*fields);
            }
        }
        pause();
    }
}

// External reads may be stale during association. Never act on a saved snapshot after profile lookup.
template<class Observe, class Saved, class Restore, class Pause>
void restoreStaIntent(const Intent& intent, Observe observe, Saved saved, Restore restore, Pause pause) {
    if (intent.phase == Phase::Prepared || intent.phase == Phase::Rejected) return;
    for (;;) {
        const auto current = observe();
        const auto mayRestore = current == StaConnection::Owned ||
            (current == StaConnection::Disconnected && (intent.phase == Phase::Owned || intent.phase == Phase::Restoring));
        const auto exists = mayRestore && !intent.previous.empty() && saved(intent.previous);
        const auto decision = staRecovery(intent.phase, current, intent.previous, exists);
        if (decision == StaRecovery::NoChange) return;
        if (decision == StaRecovery::Retry || observe() != current) {
            if (!pause()) throw Error{Busy};
            continue;
        }
        if (decision == StaRecovery::MissingProfile) throw Error{Approval};
        restore(decision);
        return;
    }
}

// The record stays durable until the appropriate OS cleanup has actually returned.
template<class Store, class RestoreSta, class Unpair>
void recoverPending(Store& store, RestoreSta restore, Unpair unpair) {
    if (const auto intent = store.read()) {
        if (intent->type == IntentType::Sta) restore(*intent);
        else unpair(*intent);
        store.clear();
    }
}
}

