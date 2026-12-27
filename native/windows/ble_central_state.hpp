#pragma once

#include "ble_inbox.hpp"
#include <algorithm>
#include <map>
#include <optional>

namespace nl_ble {
// Used under the generation's state mutex.
template<class Address>
class candidate_table {
public:
    template<class Allocate>
    uint64_t observe(bool service_matches, Address address, Allocate allocate) {
        if (!service_matches || entries_.size() >= 32 ||
            std::ranges::any_of(entries_, [&](auto const& entry) { return entry.second == address; })) return 0;
        const auto id = allocate();
        entries_.emplace(id, address);
        return id;
    }

    std::optional<Address> select(uint64_t id) {
        const auto found = entries_.find(id);
        if (found == entries_.end()) return {};
        const auto address = found->second;
        entries_.clear();
        return address;
    }

private:
    std::map<uint64_t, Address> entries_;
};

struct watcher_stop {
    bool requested = false;
    bool confirmed = false;
    bool aborted = false;

    void stopped(bool success) {
        if (confirmed) return;
        confirmed = true;
        aborted = !requested || !success;
    }

    // An aborted watcher cannot establish a link. Once WinRT reports a terminal
    // state and the worker has released its resources, a new scan may start.
    bool released(bool resources_released, bool start_called) const {
        return resources_released && (!start_called || confirmed);
    }
};

struct att_link {
    bool ready = false;
    bool closed = false;
    uint16_t mtu = 23;

    static bool valid_mtu(uint16_t value) { return value >= 23 && value <= 517; }

    bool subscribed(bool cccd_success, uint16_t value) {
        if (!cccd_success || !valid_mtu(value)) return false;
        mtu = value;
        ready = true;
        return true;
    }

    bool can_write(int length) const {
        return ready && !closed && length > 0 && length <= std::min(max_value, mtu - 3);
    }

    bool deliver_close() {
        if (!ready || closed) return false;
        closed = true;
        return true;
    }
};

// Returns false if the caller retired the operation or its budget expired.
// An expired operation is cancelled once and remains owned until terminal.
template<class Running, class Expired, class Cancel, class Pause>
bool retire_async(Running running, Expired expired, Cancel cancel, Pause pause) {
    bool cancelled = false;
    while (running()) {
        if (!cancelled && expired()) {
            cancelled = true;
            cancel();
        }
        pause();
    }
    return !cancelled && !expired();
}
}
