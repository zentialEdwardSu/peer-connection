#include "ble_central_state.hpp"
#include "pt_wfd_discovery.hpp"
#include <stdexcept>
#include <tuple>

namespace {
void check(bool condition) {
    if (!condition) throw std::runtime_error("handoff invariant failed");
}

void central() {
    nl_ble::candidate_table<int> first;
    uint64_t next = 0;
    const auto allocate = [&] { return ++next; };
    check(!first.observe(false, 99, allocate));
    check(first.observe(true, 91, allocate) == 1);
    check(!first.observe(true, 91, allocate));
    check(first.observe(true, 92, allocate) == 2);
    check(first.select(1) == 91 && !first.select(2));
    nl_ble::candidate_table<int> later;
    check(later.observe(true, 91, allocate) == 3 && !later.select(1));

    nl_ble::watcher_stop unexpectedlyStopped;
    unexpectedlyStopped.stopped(true);
    check(unexpectedlyStopped.confirmed && unexpectedlyStopped.aborted);
    nl_ble::watcher_stop intentionalStop;
    intentionalStop.requested = true;
    check(!intentionalStop.confirmed);
    intentionalStop.stopped(true);
    intentionalStop.stopped(false);
    check(intentionalStop.confirmed && !intentionalStop.aborted);

    nl_ble::att_link link;
    check(!link.subscribed(false, 23) && !link.can_write(1));
    check(!link.subscribed(true, 22) && !link.can_write(1));
    check(link.subscribed(true, 23) && link.can_write(20) && !link.can_write(21));
    link.mtu = 247;
    check(link.can_write(244) && !link.can_write(245));
    link.mtu = 517;
    check(link.can_write(512) && !link.can_write(513));
    check(link.deliver_close() && !link.deliver_close() && !link.can_write(1));

    int checks = 0, cancellations = 0;
    check(!nl_ble::retire_async([&] { return checks < 5; }, [&] { return checks >= 2; },
        [&] { ++cancellations; }, [&] { ++checks; }));
    check(checks == 5 && cancellations == 1);
    check(nl_ble::retire_async([] { return false; }, [] { return false; }, [] {}, [] {}));

    nl_ble::inbox events;
    events.start(1);
    check(events.push(1, {nl_ble::candidate, 1, {}}));
    events.start(2);
    check(!events.push(1, {nl_ble::record, 1, {42}}) && !events.front());
}

void discovery() {
    using namespace pt;
    const DeviceAddress mac{0x02, 1, 2, 3, 4, 5};
    const DeviceAddress other{0x04, 1, 2, 3, 4, 5};
    check(deviceAddress(L"02:01:02:03:04:05") == mac);
    check(!deviceAddress(L"foo-02:01:02:03:04:05") && !deviceAddress(L"02:01-02:03:04:05"));
    Bytes ies{3, 1, 149, 221, 13, 0x50, 0x6f, 0x9a, 9, 3, 6, 0, 0x02, 1, 2, 3, 4, 5};
    const auto found = parseDiscovery(ies);
    check(found && found->address == mac && found->frequency == 5745);
    auto malformed = ies;
    malformed[4]++;
    check(!parseDiscovery(malformed));
    malformed = ies;
    malformed[10]++;
    check(!parseDiscovery(malformed));
    malformed = ies;
    malformed.insert(malformed.end(), ies.begin() + 3, ies.end());
    check(!parseDiscovery(malformed));
    malformed = ies;
    malformed.insert(malformed.end(), {3, 1, 44});
    check(!parseDiscovery(malformed));
    check(uniqueAep({{L"AEP-one", mac}, {L"AEP-two", other}}, {mac}) == L"AEP-one");
    for (const auto& [endpoints, observed, code] : {
        std::tuple{std::map<std::wstring, DeviceAddress>{{L"AEP-one", mac}},
            std::set<DeviceAddress>{other}, CorrelationMissing},
        std::tuple{std::map<std::wstring, DeviceAddress>{{L"AEP-one", mac}, {L"AEP-two", mac}},
            std::set<DeviceAddress>{mac}, CorrelationAmbiguous},
        std::tuple{std::map<std::wstring, DeviceAddress>{{L"AEP-one", mac}},
            std::set<DeviceAddress>{mac, other}, CorrelationAmbiguous}
    }) {
        try { uniqueAep(endpoints, observed); check(false); }
        catch (const Error& error) { check(error.status == Endpoint && error.domain == 6 && error.native == code); }
    }
    Frame request{JoinGc, 1, 1, 0, Ok, {{Consent, {1}}, {Remaining, scalar(5000)}, {SystemPairing, {1}},
        {Ssid, {'D','I','R','E','C','T','-','A','B'}}, {Remote, {192, 168, 49, 1}},
        {FrequencyMhz, scalar(5745)}}};
    check(decodeRequest(encode(request)).fields == request.fields);
    request.fields.emplace(Aep, Bytes{'i', 'd'});
    check(decodeRequest(encode(request)).fields == request.fields);
    request.fields.emplace(Pass, Bytes(8, 'x'));
    try { decodeRequest(encode(request)); check(false); }
    catch (const Error& error) { check(error.status == Format); }
}
}

int main() {
    central();
    discovery();
}
