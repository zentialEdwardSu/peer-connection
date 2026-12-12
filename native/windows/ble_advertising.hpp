#pragma once

#include "ble_inbox.hpp"
#include <chrono>
#include <optional>

namespace nl_ble {
enum class advertisement_status { pending, full, partial };
enum class advertisement_start { pending, full, without_hint, missing_uuid, timed_out, cancelled };

// Access under the BLE state mutex. A callback can invalidate a status sample
// taken outside the mutex before that sample commits the ready transition.
struct advertising_state {
    using clock = std::chrono::steady_clock;
    static constexpr auto timeout = std::chrono::seconds(2);
    static constexpr auto poll_interval = std::chrono::milliseconds(25);

    uint64_t generation = 0;
    uint64_t abort_revision = 0;
    bool ready = false;
    std::optional<int> abort_error;

    bool current(uint64_t candidate) const {
        return candidate != 0 && generation == candidate;
    }

    bool observe_abort(uint64_t candidate, std::optional<int> error) {
        if (!current(candidate)) return false;
        ++abort_revision;
        if (error) abort_error = error;
        return ready;
    }

    bool confirm_abort(uint64_t candidate, bool live_aborted) const {
        return current(candidate) && ready && live_aborted;
    }

    advertisement_start observe_start(uint64_t candidate, uint64_t revision, advertisement_status status,
            bool requested_hint, bool configured_hint, clock::time_point now, clock::time_point deadline) {
        if (!current(candidate)) return advertisement_start::cancelled;
        if (now >= deadline) return advertisement_start::timed_out;
        if (revision != abort_revision || status == advertisement_status::pending) {
            return advertisement_start::pending;
        }
        if (status == advertisement_status::partial && !configured_hint) return advertisement_start::missing_uuid;
        ready = true;
        return status == advertisement_status::partial || (requested_hint && !configured_hint)
            ? advertisement_start::without_hint : advertisement_start::full;
    }
};
}
