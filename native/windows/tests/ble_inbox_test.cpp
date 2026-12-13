#include "ble_advertising.hpp"
#include <iostream>

using namespace nl_ble;

bool scope_and_order() {
    inbox queue;
    queue.start(1);
    if (!queue.push(1, {ready, 30, {23, 0}}) ||
        !queue.push(1, {record, 30, {1, 2}}) ||
        !queue.push(1, {closed, 30, {}})) return false;
    for (int kind : {ready, record, closed}) {
        const auto event = queue.front();
        if (!event || event->kind != kind || event->link != 30) return false;
        queue.pop();
    }
    if (!queue.push(1, {candidate, 1, {}})) return false;
    queue.start(2);
    if (queue.front() || queue.push(1, {record, 30, {3}})) return false;
    queue.fail(1, failed, 30);
    if (queue.front() || !queue.push(2, {ready, 31, {23, 0}})) return false;
    return queue.front()->link == 31;
}

bool overflow_is_terminal() {
    for (const auto payload_size : {0, max_value}) {
        inbox queue;
        queue.start(3);
        size_t accepted = 0;
        while (queue.push(3, {record, 42, std::vector<uint8_t>(payload_size)})) ++accepted;
        if (accepted != (payload_size == 0 ? max_events : max_bytes / max_value)) return false;
        const auto event = queue.front();
        if (!event || event->kind != overflow || event->link != 42) return false;
        queue.pop();
        if (queue.front() || queue.push(3, {record, 42, {1}})) return false;
    }
    return true;
}

bool advertising_startup() {
    using namespace std::chrono_literals;
    using status = advertisement_status;
    using result = advertisement_start;
    const advertising_state::clock::time_point start{};
    const auto deadline = start + advertising_state::timeout;
    advertising_state state;
    state.generation = 7;
    for (auto elapsed : {0ms, 25ms, 50ms}) {
        if (state.observe_abort(7, 4) ||
            state.observe_start(7, state.abort_revision, status::pending, false, false,
                start + elapsed, deadline) != result::pending) return false;
    }
    const auto first_ready_sample = state.abort_revision;
    if (state.observe_abort(7, std::nullopt) ||
        state.observe_start(7, first_ready_sample, status::full, false, false,
            start + 75ms, deadline) != result::pending ||
        state.observe_start(7, state.abort_revision, status::full, false, false,
            start + 100ms, deadline) != result::full) return false;

    // A delayed callback for a startup abort sees a live advertiser. A
    // subsequent abort confirmed by the provider is terminal.
    if (!state.observe_abort(7, 4) || state.confirm_abort(7, false) ||
        !state.observe_abort(7, 5) || !state.confirm_abort(7, true) ||
        state.abort_error != 5) return false;

    state = {};
    state.generation = 9;
    if (state.observe_abort(7, 4) || state.confirm_abort(7, true) ||
        state.abort_error || state.abort_revision != 0 ||
        state.observe_start(7, 0, status::full, false, false, start, deadline) != result::cancelled) return false;
    if (state.observe_abort(9, 6) ||
        state.observe_start(9, state.abort_revision, status::pending, false, false,
            deadline - 25ms, deadline) != result::pending ||
        state.observe_start(9, state.abort_revision, status::pending, false, false,
            deadline, deadline) != result::timed_out ||
        state.observe_start(9, state.abort_revision, status::full, false, false,
            deadline + 25ms, deadline) != result::timed_out) return false;
    return !state.ready && state.abort_error == 6;
}

bool advertising_hint_policy() {
    using status = advertisement_status;
    using result = advertisement_start;
    const auto outcome = [](status live, bool requested, bool configured) {
        advertising_state state;
        state.generation = 1;
        const advertising_state::clock::time_point now{};
        return state.observe_start(1, 0, live, requested, configured, now, now + advertising_state::timeout);
    };
    return outcome(status::full, false, false) == result::full &&
        outcome(status::full, true, true) == result::full &&
        outcome(status::full, true, false) == result::without_hint &&
        outcome(status::partial, true, true) == result::without_hint &&
        outcome(status::partial, true, false) == result::missing_uuid &&
        outcome(status::partial, false, false) == result::missing_uuid;
}

int main() {
    if (!scope_and_order() || !overflow_is_terminal()) {
        std::cerr << "BLE event ordering, generation scope or terminal overflow failed\n";
        return 1;
    }
    if (!advertising_startup() || !advertising_hint_policy()) {
        std::cerr << "BLE advertising startup, abort handling or hint policy failed\n";
        return 1;
    }
    std::cout << "BLE event ordering, generation scope and terminal overflow PASS\n";
    return 0;
}
