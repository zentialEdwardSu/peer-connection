#include "ble_advertising.hpp"
#include "ble_discovery.hpp"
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

bool dynamic_candidates() {
    using namespace std::chrono_literals;
    const discovery_hint android{0xd1, 0x1f, 0x81, 0x73, 0x4a, 0xb2, 0x10, 0x7c, 0x55, 0xe9};
    const winrt::guid uuid{L"d36f7a91-9452-d11f-8173-4ab2107c55e9"};
    constexpr std::array<uint8_t, 16> air{0xe9, 0x55, 0x7c, 0x10, 0xb2, 0x4a, 0x73, 0x81, 0x1f, 0xd1,
        0x52, 0x94, 0x91, 0x7a, 0x6f, 0xd3};
    auto malformed = android;
    malformed[1] |= 0x80;
    if (discovery_uuid(android) != uuid || discovery_from_uuid(uuid) != android ||
        discovery_from_ad_uuid(air) != android || decode_discovery_hint(malformed) ||
        discovery_from_uuid(winrt::guid{L"b6e4f100-77b7-4d35-9f52-3b4be45c3010"})) return false;
    malformed = android;
    std::fill_n(malformed.begin() + 2, 4, 0);
    if (decode_discovery_hint(malformed)) return false;

    auto current = android;
    current[0] = 0xd2;
    const winrt::guid current_uuid{L"d36f7a91-9452-d21f-8173-4ab2107c55e9"};
    auto current_air = air;
    current_air[9] = 0xd2;
    if (discovery_uuid(current) != current_uuid || discovery_from_uuid(current_uuid) != current ||
        discovery_from_ad_uuid(current_air) != current) return false;
    auto joinable = current;
    joinable[1] = 0x3e;
    if (discovery_from_uuid(discovery_uuid(joinable)) != joinable) return false;
    for (const uint8_t flags : std::array<uint8_t, 5>{0x13, 0x3c, 0x2e, 0x5f, 0x9f}) {
        malformed = current;
        malformed[1] = flags;
        if (decode_discovery_hint(malformed)) return false;
    }
    malformed = current;
    std::fill_n(malformed.begin() + 2, 4, 0);
    if (decode_discovery_hint(malformed)) return false;

    auto planned = current;
    planned[0] = 0xd3;
    if (decode_discovery_hint(planned)) return false;
    planned[1] = 0xfe;
    if (discovery_from_uuid(discovery_uuid(planned)) != planned) return false;
    planned[1] = 0xfc;
    if (decode_discovery_hint(planned)) return false;
    auto classic = current;
    classic[0] = 0xd4;
    for (const uint8_t flags : std::array<uint8_t, 4>{0x1c, 0x1f, 0x3e, 0x5c}) {
        classic[1] = flags;
        auto legacy_air = air;
        legacy_air[9] = 0xd4;
        legacy_air[8] = flags;
        if (discovery_from_uuid(discovery_uuid(classic)) != classic ||
            discovery_from_ad_uuid(legacy_air) != classic) return false;
    }
    for (const uint8_t flags : std::array<uint8_t, 6>{0x0c, 0x10, 0x3c, 0x5e, 0x7e, 0x9e}) {
        classic[1] = flags;
        if (decode_discovery_hint(classic)) return false;
    }
    discovery_candidates<int> table;
    uint64_t next = 0;
    const auto allocate = [&] { return ++next; };
    const discovery_candidates<int>::clock::time_point now{};
    const auto first = table.observe(8, {android, -65, connectability::yes}, now, allocate);
    const auto response = table.observe(8, {android, -70, connectability::unknown}, now + 1s, allocate);
    const auto refresh = table.observe(8, {android, -72, connectability::unknown}, now + 2s, allocate);
    if (!first || response || !refresh || refresh->first != first->first ||
        refresh->second.connectable != connectability::yes || refresh->second.rssi != -72) return false;

    auto newer = current;
    newer[5] = 0xb3;
    const auto updated = table.observe(8, {newer, -65, connectability::yes}, now + 3s, allocate);
    if (!updated || updated->first != first->first || table.select(first->first, android, now + 3s) ||
        table.select(first->first, newer, now + 18s)) return false;
    const auto selected = table.select(first->first, newer, now + 4s);
    if (!selected || selected->address != 8 || discovery_uuid(selected->hint) == uuid) return false;
    const auto denied = table.observe(8, {newer, -65, connectability::no}, now + 5s, allocate);
    return denied && denied->first != first->first && !table.select(denied->first, newer, now + 5s);
}

bool dynamic_updates_cannot_mask_terminals() {
    inbox queue;
    queue.start(2);
    for (int i = 0; i < 80; ++i) {
        if (!queue.push(2, {discovery_candidate, 9, {static_cast<uint8_t>(i)}})) return false;
    }
    if (!queue.push(2, {ready, 7, {23, 0}}) || !queue.front() || queue.front()->kind != ready) return false;
    queue.pop();
    if (!queue.front() || queue.front()->kind != discovery_candidate || queue.front()->link != 9 ||
            queue.front()->payload != std::vector<uint8_t>{79}) return false;
    queue.fail(2, failed);
    if (!queue.front() || queue.front()->kind != failed) return false;
    queue.pop();
    return !queue.front() && !queue.push(1, {discovery_candidate, 9, {}});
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
    if (!dynamic_candidates() || !dynamic_updates_cannot_mask_terminals()) {
        std::cerr << "BLE dynamic UUID, candidate selection or event priority failed\n";
        return 1;
    }
    std::cout << "BLE event ordering, generation scope and terminal overflow PASS\n";
    return 0;
}
