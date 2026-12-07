#pragma once

#include "pt_wfd_protocol.hpp"
#include <optional>
#include <utility>
#include <string_view>

namespace pt {
enum class StaRecovery { NoChange, Retry, Disconnect, Restore, MissingProfile };
enum class IntentType { Sta = 1, Gc = 2 };
enum class Phase { Prepared, Submitted, Owned, Rejected, Restoring };

struct Intent {
    IntentType type;
    std::wstring operation;
    std::wstring previous;
    std::wstring target;
    std::wstring identity;
    Phase phase = Phase::Submitted;
};

enum class StaConnection { Unknown, Original, Disconnected, Owned, Other };

inline StaRecovery staRecovery(Phase phase, StaConnection connection, std::wstring_view previous,
                               bool previousExists) {
    if (phase == Phase::Prepared || phase == Phase::Rejected) return StaRecovery::NoChange;
    if (connection == StaConnection::Unknown) return StaRecovery::Retry;
    if (connection == StaConnection::Other) return StaRecovery::NoChange;
    if (connection == StaConnection::Original || connection == StaConnection::Disconnected)
        return phase == Phase::Submitted || (connection == StaConnection::Disconnected && !previous.empty())
            ? StaRecovery::Retry : StaRecovery::NoChange;
    if (previous.empty()) return StaRecovery::Disconnect;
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
        const auto exists = current == StaConnection::Owned && !intent.previous.empty() && saved(intent.previous);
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

