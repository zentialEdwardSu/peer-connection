#pragma once

#include "pt_wfd_types.hpp"
#include <optional>
#include <utility>

namespace pt {
struct HostAddress {
    Bytes ip;
    uint32_t scope = 0;
    bool invalidScope = false;
};

enum GcEndpointFailure : uint32_t {
    InvalidScope = 1, AmbiguousInterface, ConflictingEndpoints, AddressPending, AdapterMismatch, NoEndpoints,
};

inline Error gcEndpointError(GcEndpointFailure reason, Status status = Endpoint) {
    return {status, 5, reason};
}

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
        if ((remote.ip.size() != 4 && remote.ip.size() != 16) || local.ip.size() != remote.ip.size()) return;
        if (local.invalidScope || remote.invalidScope ||
            (local.scope && remote.scope && local.scope != remote.scope)) throw gcEndpointError(InvalidScope);
        auto& family = local.ip.size() == 4 ? ipv4_ : ipv6_;
        const auto scope = local.scope ? local.scope : remote.scope;
        const Interface* match = nullptr;
        const Interface* located = nullptr;
        bool hasAddress = false;
        bool ambiguousLocation = false;
        bool unavailableGuid = false;
        for (const auto& candidate : candidates) {
            if (candidate.ip != local.ip || (scope && scope != candidate.index)) continue;
            hasAddress = true;
            if (!followsAdapter(candidate)) continue;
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
            if (match && !sameInterface(*match, candidate)) throw gcEndpointError(AmbiguousInterface);
            match = &candidate;
        }
        if (unavailableGuid)
            throw gcEndpointError(AmbiguousInterface, ambiguousLocation ? Endpoint : pt::Interface);
        if (!match) {
            family.unresolved = hasAddress ? AdapterMismatch : AddressPending;
            return;
        }
        if (family.selection &&
            (!sameInterface(family.selection->local, *match) || family.selection->local.ip != local.ip ||
             family.selection->remote != remote.ip)) throw gcEndpointError(ConflictingEndpoints);
        family.selection = Selection{*match, remote.ip};
        if (ipv4_.selection && ipv6_.selection &&
            ipv4_.selection->local.luid.Value != ipv6_.selection->local.luid.Value)
            throw gcEndpointError(ConflictingEndpoints);
    }

    std::optional<Selection> result(bool final, bool allowIpv6 = true) {
        if (ipv4_.selection && !ipv4_.unresolved) return std::move(ipv4_.selection);
        if (!ipv4_.unresolved && allowIpv6 && !ipv6_.unresolved && ipv6_.selection)
            return std::move(ipv6_.selection);
        if (final) throw gcEndpointError(ipv4_.unresolved.value_or(ipv6_.unresolved.value_or(NoEndpoints)));
        return std::nullopt;
    }

private:
    static bool sameInterface(const Interface& first, const Interface& second) {
        return first.index == second.index && first.luid.Value == second.luid.Value;
    }

    struct Family {
        std::optional<Selection> selection;
        std::optional<GcEndpointFailure> unresolved;
    };
    Family ipv4_, ipv6_;
};

template<class Interface, class LookupGuid>
Fields endpointFields(const Interface& address, LookupGuid lookupGuid) {
    const auto guid = lookupGuid(address.luid);
    Fields fields{.luid = address.luid.Value, .if_index = address.index};
    if (!guid || guid->size() != std::size(fields.guid)) throw Error{pt::Interface};
    std::ranges::copy(*guid, fields.guid);
    fields.local = buffer<pt_wfd_address>(address.ip);
    return fields;
}
}

