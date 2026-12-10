#pragma once

#include "pt_wfd_protocol.hpp"
#include <optional>
#include <utility>

namespace pt {
struct HostAddress {
    Bytes ip;
    uint32_t scope = 0;
    bool invalidScope = false;
};

template<class Interface>
class GcEndpointSelector {
public:
    struct Selection {
        Interface local;
        Bytes remote;
    };

    template<class Candidates, class FollowsAdapter, class LookupGuid>
    void consider(const Candidates& candidates, const HostAddress& local, const HostAddress& remote,
                  FollowsAdapter followsAdapter, const std::optional<Bytes>& adapterGuid, LookupGuid lookupGuid) {
        if (remote.ip.empty() || local.ip.size() != remote.ip.size()) return;
        if (local.invalidScope || remote.invalidScope ||
            (local.scope && remote.scope && local.scope != remote.scope)) throw Error{Endpoint};
        const auto scope = local.scope ? local.scope : remote.scope;
        const Interface* match = nullptr;
        const Interface* located = nullptr;
        bool ambiguousLocation = false;
        bool unavailableGuid = false;
        for (const auto& candidate : candidates) {
            if (candidate.ip != local.ip || (scope && scope != candidate.index) || !followsAdapter(candidate)) continue;
            if (!located) located = &candidate;
            else if (sameInterface(*located, candidate)) continue;
            else ambiguousLocation = true;
            if (adapterGuid) {
                const auto guid = lookupGuid(candidate.luid);
                if (!guid) {
                    unavailableGuid = true;
                    continue;
                }
                if (*guid != *adapterGuid) continue;
            }
            if (match && !sameInterface(*match, candidate)) throw Error{Endpoint};
            match = &candidate;
        }
        if (unavailableGuid) throw Error{ambiguousLocation ? Endpoint : pt::Interface};
        if (!match || (selection_ && (!sameInterface(selection_->local, *match) || selection_->remote != remote.ip)))
            throw Error{Endpoint};
        selection_ = Selection{*match, remote.ip};
    }

    std::optional<Selection> result(bool hadPairs) {
        if (hadPairs && !selection_) throw Error{Endpoint};
        return std::move(selection_);
    }

private:
    static bool sameInterface(const Interface& first, const Interface& second) {
        return first.index == second.index && first.luid.Value == second.luid.Value;
    }

    std::optional<Selection> selection_;
};

template<class Interface, class LookupGuid>
Fields endpointFields(const Interface& address, LookupGuid lookupGuid) {
    auto guid = lookupGuid(address.luid);
    if (!guid) throw Error{pt::Interface};
    return {
        {Guid, std::move(*guid)}, {Luid, scalar(address.luid.Value, 8)}, {IfIndex, scalar(address.index)},
        {Local, address.ip},
    };
}
}

