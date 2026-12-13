#include "pt_wfd.h"
#include "pt_wfd_platform.hpp"
#include "pt_wfd_ap_clients.hpp"
#include "pt_wfd_interface.hpp"
#include "pt_wfd_pairing.hpp"
#include "pt_wfd_recovery.hpp"
#include "pt_wfd_wlan_notification.hpp"

#include <atomic>
#include <cstdlib>
#include <cstdio>
#include <future>
#include <iostream>
#include <optional>
#include <thread>
#include <tuple>

extern "C" int wfd_c_read_query(const uint8_t*, uint32_t);
extern "C" void wfd_c_write_caps(uint8_t*);

namespace {
using namespace pt;
using namespace std::chrono_literals;
std::atomic<unsigned> starts[3];
std::atomic<unsigned> releases[3];
std::atomic<bool> stall = false;
std::atomic<bool> drop = false;
std::atomic<bool> associated = false;
std::atomic<unsigned> recoveries = 0;

void require(bool result, const char* label) {
    if (!result) {
        std::cerr << "FAIL " << label << '\n';
        std::exit(1);
    }
}

constexpr GUID fixtureAdapter{1};
constexpr DWORD finalWlanReason = 12345;

void wlanEvent(ConnectNotification& sink, DWORD code, DWORD reason,
               DWORD source = WLAN_NOTIFICATION_SOURCE_ACM, GUID adapter = fixtureAdapter,
               const wchar_t* profile = L"temp", Bytes ssid = {},
               WLAN_CONNECTION_MODE mode = wlan_connection_mode_profile, bool secured = true) {
    WLAN_CONNECTION_NOTIFICATION_DATA payload{};
    wcscpy_s(payload.strProfileName, profile);
    payload.wlanReasonCode = reason;
    payload.wlanConnectionMode = mode;
    payload.dot11BssType = dot11_BSS_type_infrastructure;
    payload.bSecurityEnabled = secured;
    payload.dot11Ssid.uSSIDLength = static_cast<ULONG>(ssid.size());
    std::ranges::copy(ssid, payload.dot11Ssid.ucSSID);
    WLAN_NOTIFICATION_DATA event{source, code, adapter, sizeof(payload), &payload};
    ConnectNotification::callback(&event, &sink);
}

Fields fixtureGc(const std::string& scenario) {
    struct Address { unsigned index; struct { unsigned Value; } luid; Bytes ip; };
    const Bytes ip{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    auto remoteIp = ip;
    remoteIp.back() = 2;
    std::array<Address, 2> candidates{{{7, {11}, ip}, {9, {22}, ip}}};
    if (scenario.back() == '1') std::ranges::reverse(candidates);
    const auto scope = scenario.starts_with("bare") ? 0u : 9u;
    const auto remoteScope = scenario.starts_with("conflict") ? 7u : 0u;
    GcEndpointSelector<Address> selector;
    auto follows = [](const auto&) { return true; };
    const std::optional<Bytes> adapter = scope && !scenario.starts_with("pair")
        ? std::optional{Bytes(16, 42)} : std::nullopt;
    unsigned lookups = 0;
    auto lookupGuid = [&](const auto& luid) -> std::optional<Bytes> {
        require(luid.Value == 22, "explicit scope selects the only GUID lookup candidate");
        ++lookups;
        if (lookups == 1 && scenario.starts_with("lookup")) return std::nullopt;
        if (lookups == 1 && scenario.starts_with("mismatch")) return Bytes(16, 17);
        if (lookups == 2 && scenario.starts_with("missing")) return std::nullopt;
        return Bytes(16, 42);
    };
    selector.consider(candidates, {ip, scope}, {remoteIp, remoteScope}, follows, adapter, lookupGuid);
    if (scenario.starts_with("pair")) {
        selector.consider(candidates, {ip, 7}, {remoteIp}, follows, std::nullopt, lookupGuid);
    }
    const auto selected = selector.result(true);
    auto fields = endpointFields(selected->local, lookupGuid);
    fields.emplace(Remote, selected->remote);
    return fields;
}

void verifyGcDualStack() {
    struct Address { unsigned index; struct { unsigned Value; } luid; Bytes ip; };
    const Address ipv4{7, {22}, {192, 168, 49, 2}};
    const Address ipv6{9, {22}, {0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}};
    auto remote6 = ipv6.ip;
    remote6.back() = 2;
    const Bytes remote4{192, 168, 49, 1};
    const auto follows = [](const auto&) { return true; };
    const auto lookup = [](auto) -> std::optional<Bytes> { return std::nullopt; };
    GcEndpointSelector<Address> early;
    early.consider(std::array{ipv6}, {ipv4.ip}, {remote4}, follows, std::nullopt, lookup);
    early.consider(std::array{ipv6}, {ipv6.ip, 9}, {remote6}, follows, std::nullopt, lookup);
    require(!early.result(false), "wait for the reported IPv4 pair to get a local address");
    GcEndpointSelector<Address> ready;
    ready.consider(std::array{ipv4, ipv6}, {ipv6.ip, 9}, {remote6}, follows, std::nullopt, lookup);
    ready.consider(std::array{ipv4, ipv6}, {ipv4.ip}, {remote4}, follows, std::nullopt, lookup);
    const auto selection = ready.result(true);
    require(selection->local.index == 7 && selection->remote == remote4,
            "prefer same-adapter IPv4 once both endpoint pairs are ready");
}

Fields fixtureSta(Operation& operation, bool rejected, const Fields& fields) {
    ConnectNotification notifications(fixtureAdapter, L"temp");
    auto phase = Phase::Prepared;
    unsigned pauses = 0;
    unsigned probes = 0;
    return joinStaIntent([&] { operation.checkpoint(); }, [&](Phase next) { phase = next; }, [&] {
        require(phase == Phase::Submitted, "durable submission precedes native connection");
        wlanEvent(notifications, wlan_notification_acm_connection_complete, 97, WLAN_NOTIFICATION_SOURCE_MSM);
        wlanEvent(notifications, wlan_notification_acm_connection_complete, 98, WLAN_NOTIFICATION_SOURCE_ACM, GUID{2});
        wlanEvent(notifications, wlan_notification_acm_connection_complete, 99, WLAN_NOTIFICATION_SOURCE_ACM,
                  fixtureAdapter, L"wrong-profile");
        wlanEvent(notifications, wlan_notification_acm_connection_attempt_fail, 100);
        require(!notifications.read(), "intermediate, foreign and wrong-profile notifications leave STA pending");
    }, [&] { return notifications.read(); }, [&]() -> std::optional<Fields> {
        require(!rejected && pauses > 0, "address checked only after final success");
        if (++probes == 1) return std::nullopt;
        require(pauses == 2, "no UP until the second target/address observation succeeds");
        return fields;
    }, [&] {
        if (++pauses == 1) {
            wlanEvent(notifications, wlan_notification_acm_connection_attempt_fail, 101);
            wlanEvent(notifications, wlan_notification_acm_connection_complete, rejected ? finalWlanReason : 0);
        }
    });
}

class FakePlatform final : public Platform {
public:
    uint32_t capabilities() override { return 11; }
    void recover() override { ++recoveries; }
    void recoverSta() override { strict_ = false; }
    Fields staCheck(const Frame& request) override {
        strict_ = false;
        const auto admission = staAdmission(associated ? StaConnection::Original : StaConnection::Disconnected,
            request.fields.contains(StaAllowDisruption), true);
        return {{StaAssociation, scalar(static_cast<uint8_t>(admission), 1)}};
    }
    Fields staStatus() const override {
        if (!strict_) return {};
        Fields report{{StaUplinkChanged, scalar(changed_, 1)}};
        if (cleaned_) report.emplace(StaRecoveryOutcome, scalar(changed_ ? 1 : 2, 1));
        return report;
    }
    Fields start(const Frame& request, Operation& operation) override {
        const auto slot = request.kind == JoinSta ? 0 : request.kind == StartAp ? 1 : 2;
        strict_ = strictSta(request);
        changed_ = strict_ && associated;
        cleaned_ = false;
        active_ = slot;
        ++starts[slot];
        while (stall) {
            operation.checkpoint();
            std::this_thread::sleep_for(2ms);
        }
        Fields fields{{Guid, Bytes(16, 42)}, {Luid, scalar(801, 8)}, {IfIndex, scalar(15)},
                      {Local, {127, 0, 0, 1}}};
        if (strict_) {
            const auto ssid = request.fields.at(Ssid);
            if (ssid == Bytes{'D','I','R','E','C','T','-','f','a','i','l'}) throw Error{Auth, 3, finalWlanReason};
            fields[Local] = {192, 168, 49, 2};
            fields.emplace(Remote, Bytes{192, 168, 49, 1});
            fields.emplace(FrequencyMhz, scalar(5745));
            return fields;
        }
        if (slot == 1) {
            fields.emplace(Ssid, Bytes{'s'});
            fields.emplace(Pass, Bytes(32, 't'));
            fields.emplace(FrequencyMhz, scalar(legacyGroupFrequency(149)));
        }
        if (slot == 0 && request.fields.at(Ssid) != Bytes{'s'})
            return fixtureSta(operation, request.fields.at(Ssid) == Bytes{'f'}, fields);
        if (slot == 2) {
            const auto& aep = request.fields.at(Aep);
            if (aep != Bytes{'i', 'd'}) return fixtureGc(std::string(aep.begin(), aep.end()));
            auto answer = operation.pair({{Aep, request.fields.at(Aep)}, {PairKind, scalar(3, 1)}});
            if (number(answer.fields.at(Consent)) == 0) throw Error{Denied};
            fields.emplace(Remote, Bytes{127, 0, 0, 2});
        }
        return fields;
    }
    void scan(const Frame&, Operation& operation) override { operation.found({{Aep, {'i', 'd'}}}); }
    void refresh() override { if (drop) throw Error{GroupLost}; }
    void release() override {
        if (active_ >= 0) ++releases[active_];
        if (strict_) cleaned_ = true;
        active_ = -1;
    }
private:
    int active_ = -1;
    bool strict_ = false;
    bool changed_ = false;
    bool cleaned_ = false;
};

void submit(uint64_t session, const Frame& frame, Status status = Ok) {
    const auto bytes = encode(frame);
    require(pt_wfd_submit(session, bytes.data(), static_cast<uint32_t>(bytes.size())) == status, "submit status");
}

Bytes poll(uint64_t session, Kind kind, Status terminal, uint64_t id, uint64_t lease = 0) {
    uint32_t needed = 0;
    require(pt_wfd_poll(session, 1000, nullptr, 0, &needed) == TooLarge, "query event size");
    Bytes data(needed);
    uint32_t used = 0;
    require(pt_wfd_poll(session, 0, data.data(), needed, &used) == Ok && used == needed, "consume same event");
    auto view = std::span(data);
    require(number(view.subspan(8, 2)) == kind && number(view.subspan(12, 4)) == terminal, "event kind or status");
    require(number(view.subspan(16, 8)) == id && number(view.subspan(32, 8)) == lease, "event correlation");
    return data;
}

Fields sta() {
    return {{Ssid, {'s'}}, {Pass, Bytes(8, 'p')}, {Consent, {1}}, {Remaining, scalar(3000)}};
}

void verifyRecovery() {
    struct Store {
        std::optional<Intent> durable;
        std::optional<Intent> read() const { return durable; }
        void clear() { durable.reset(); }
    } store{Intent{IntentType::Gc, L"operation", {}, L"explicitly-owned-AEP", {}}};
    int unpairs = 0;
    auto restore = [](const Intent&) { require(false, "GC intent must not restore a WLAN profile"); };
    try {
        recoverPending(store, restore, [&](const Intent& value) {
            require(value.target == L"explicitly-owned-AEP", "exact AEP on recovery");
            ++unpairs;
            throw Error{Auth};
        });
        require(false, "unpair failure must propagate");
    } catch (const Error& error) {
        require(error.status == Auth && store.durable.has_value() && unpairs == 1,
                "failed unpair retains the durable record");
    }
    recoverPending(store, restore, [&](const Intent&) { ++unpairs; });
    recoverPending(store, restore, [&](const Intent&) { ++unpairs; });
    require(!store.durable && unpairs == 2, "restart retries unpair once and clears only after success");
}

void verifyApReferences() {
    struct Device { bool disconnected = false; };
    using Pointer = std::shared_ptr<Device>;
    struct Async {
        std::optional<Pointer> result;
        unsigned cancelled = 0;
    };
    const auto first = std::make_shared<Async>();
    const auto second = std::make_shared<Async>();
    const auto late = std::make_shared<Async>();
    auto a = std::make_shared<Device>();
    auto b = std::make_shared<Device>();
    auto pending = [](const auto& state) { return std::optional{state}; };
    auto finish = [](const auto& state) { return std::exchange(state->result, std::nullopt); };
    auto id = [&](const Pointer& device) { return device == a ? L"a" : L"b"; };
    auto disconnected = [](const Pointer& device) { return device->disconnected; };
    using Request = std::shared_ptr<Async>;
    ApAssociations<Request, Request, Pointer> clients;
    clients.service(std::vector{first, second}, pending, finish, id, disconnected);
    require(clients.size() == 0, "two independent FromIdAsync requests are pending");
    second->result = b;
    first->result = a;
    clients.service(std::vector<Request>{}, pending, finish, id, disconnected);
    require(clients.size() == 2 && a.use_count() == 2 && b.use_count() == 2, "AP retains both clients");
    a->disconnected = true;
    clients.service(std::vector{late}, pending, finish, id, disconnected);
    require(a.use_count() == 1 && b.use_count() == 2, "one disconnect does not release the other client");
    clients.close([](const auto& state) { ++state->cancelled; });
    late->result = a;
    clients.service(std::vector{late}, pending, finish, id, disconnected);
    require(late->cancelled == 1 && clients.size() == 0 && b.use_count() == 1,
            "late FromIdAsync completion cannot republish after close");
}

void verifyStaTransitions() {
    struct Store {
        std::optional<Intent> stored;
        auto read() const { return stored; }
        void clear() { stored.reset(); }
    } store{Intent{IntentType::Sta, L"op", L"original", L"temp", L"ssid", Phase::Prepared}};
    int restores = 0;
    auto connection = StaConnection::Original;
    int ticks = 0;
    auto restore = [&](const Intent& value) {
        restoreStaIntent(value, [&] { return connection; }, [](auto name) { return name == L"original"; },
            [&](StaRecovery decision) {
                require(decision == StaRecovery::Restore, "owned target restores only the original profile");
                ++restores;
                connection = StaConnection::Original;
            }, [&] { return ++ticks < 3; });
    };
    auto unpair = [](const Intent&) { require(false, "WLAN recovery does not unpair"); };
    recoverPending(store, restore, unpair);
    require(!store.stored && restores == 0 && ticks == 0, "crash before submission clears prepared intent");
    store.stored = Intent{IntentType::Sta, L"op", L"original", L"temp", L"ssid", Phase::Submitted};
    try {
        recoverPending(store, restore, unpair);
        require(false, "OS not yet showing target is not a cleanup acknowledgement");
    } catch (const Error& e) {
        require(e.status == Busy && store.stored && restores == 0 && ticks == 3, "unknown keeps journal on budget");
    }
    connection = StaConnection::Owned;
    recoverPending(store, restore, unpair);
    recoverPending(store, restore, unpair);
    require(!store.stored && restores == 1, "restart sees late target and restores once");
    store.stored = Intent{IntentType::Sta, L"op2", L"original", L"temp2", L"ssid", Phase::Submitted};
    connection = StaConnection::Other;
    recoverPending(store, restore, unpair);
    require(!store.stored && restores == 1, "user-switched profile wins");

    ConnectNotification notifications(fixtureAdapter, L"temp");
    bool cancel = false;
    store.stored = Intent{IntentType::Sta, L"op3", L"original", L"temp", L"ssid", Phase::Prepared};
    try {
        joinStaIntent([&] { if (cancel) throw Error{Cancelled}; }, [&](Phase phase) { store.stored->phase = phase; },
            [&] { wlanEvent(notifications, wlan_notification_acm_connection_attempt_fail, 100); },
            [&] { return notifications.read(); }, [] {
                require(false, "intermediate notification cannot probe for UP");
                return std::optional<int>{};
            }, [&] { cancel = true; });
        require(false, "cancellation must terminate");
    } catch (const Error& e) {
        require(e.status == Cancelled && store.stored->phase == Phase::Submitted,
                "attempt_fail before cancel retains pending association intent");
    }
    connection = StaConnection::Original;
    ticks = 0;
    try {
        recoverPending(store, restore, unpair);
        require(false, "intermediate attempt never acknowledges cleanup");
    } catch (const Error& e) {
        require(e.status == Busy && store.stored && restores == 1, "cancel keeps journal on recovery budget");
    }
    for (auto phase : {Phase::Owned, Phase::Restoring}) {
        store.stored = Intent{IntentType::Sta, L"op4", L"original", L"temp", L"ssid", phase};
        connection = StaConnection::Disconnected;
        recoverPending(store, restore, unpair);
        require(!store.stored && connection == StaConnection::Original, "lost GO restores a saved profile");
    }
    require(restores == 3, "each lost owned connection restores once");
}

void verifyStrictStaPolicy() {
    require(staAdmission(StaConnection::Disconnected, false, false) == StaAdmission::Idle,
            "an idle selected adapter is eligible without disruption consent");
    for (const auto [connection, consent, restorable, reason] : {
             std::tuple{StaConnection::Unknown, true, true, StaAssociationBusy},
             std::tuple{StaConnection::Original, false, true, StaDisruptionDenied},
             std::tuple{StaConnection::Original, true, false, StaOriginalUnsafe}}) {
        try {
            staAdmission(connection, consent, restorable);
            require(false, "unsafe admission rejected");
        } catch (const Error& e) {
            require(e.domain == 7 && e.native == reason, "admission error retains exact reason");
        }
    }
    require(staAdmission(StaConnection::Original, true, true) == StaAdmission::Associated,
            "associated adapter needs consent and a restorable profile");

    Intent intent{IntentType::Sta, L"op", L"original", L"temp", L"ssid", Phase::Prepared,
        StrictStaIntent{801, L"6f", std::wstring(64, L'f'), false}};
    auto action = [&](StaConnection connection, bool foreign = false, bool settled = true, bool saved = true) {
        return strictStaAction(intent, connection, foreign, settled, saved);
    };
    require(action(StaConnection::Disconnected) == StrictStaAction::UserOverride,
            "disconnection before submission is outside the join's ownership");
    intent.phase = Phase::Submitted;
    require(action(StaConnection::Disconnected, false, false) == StrictStaAction::Wait &&
            action(StaConnection::Original, false, false) == StrictStaAction::Wait &&
            action(StaConnection::Disconnected) == StrictStaAction::Restore,
            "pending live submission retains its journal and a settled restart can recover");
    for (const auto phase : {Phase::Owned, Phase::Rejected, Phase::Restoring}) {
        intent.phase = phase;
        require(action(StaConnection::Disconnected) == StrictStaAction::Restore &&
                action(StaConnection::Disconnected, false, true, false) == StrictStaAction::MissingProfile,
                "GO loss and rejected association restore only a matching saved profile");
        require(action(StaConnection::Other) == StrictStaAction::UserOverride &&
                action(StaConnection::Unknown) == StrictStaAction::Wait,
                "another connection wins while a transition remains pending");
    }
    require(action(StaConnection::Owned, true) == StrictStaAction::Wait &&
            action(StaConnection::Unknown, true) == StrictStaAction::Wait &&
            action(StaConnection::Disconnected, true) == StrictStaAction::UserOverride,
            "a foreign attempt cannot clear the intent while association ownership is unresolved");
    intent.phase = Phase::Relinquishing;
    require(action(StaConnection::Owned) == StrictStaAction::Wait &&
            action(StaConnection::Other) == StrictStaAction::UserOverride,
            "restart retains a foreign attempt until relinquishment is verified");
    intent.phase = Phase::Owned;
    intent.previous.clear();
    require(action(StaConnection::Owned) == StrictStaAction::Disconnect &&
            action(StaConnection::Disconnected) == StrictStaAction::Complete,
            "initial idle cleanup only disconnects its temporary connection");

    require(staSubnetContains({192, 168, 49, 2}, {192, 168, 49, 1}, 24) &&
            !staSubnetContains({192, 168, 49, 2}, {192, 168, 50, 1}, 24) &&
            !staSubnetContains({192, 168, 49, 2}, {192, 168, 49, 255}, 24) &&
            !staSubnetContains({192, 168, 49, 2}, {192, 168, 49, 2}, 24) &&
            !staSubnetContains({169, 254, 1, 2}, {169, 254, 1, 1}, 16) &&
            !staSubnetContains({192, 168, 49, 2}, {192, 168, 49, 1}, 0), "only usable on-link IPv4 accepted");
    require(staFreshAddress({}, 10) && staFreshAddress(9, 10) && !staFreshAddress(10, 10) &&
            !staFreshAddress(11, 10) && !staFreshAddress({}, 0), "stale and unobserved addresses rejected");

    const Bytes network{'D', 'I', 'R', 'E', 'C', 'T', '-', 'a', 'b'};
    ConnectNotification observed(fixtureAdapter, L"temp", network, L"original", {'o'});
    auto emit = [&](DWORD code, DWORD reason, Bytes ssid, const wchar_t* profile = L"temp",
                    WLAN_CONNECTION_MODE mode = wlan_connection_mode_temporary_profile, bool secure = true) {
        wlanEvent(observed, code, reason, WLAN_NOTIFICATION_SOURCE_ACM, fixtureAdapter, profile, ssid, mode, secure);
    };
    emit(wlan_notification_acm_connection_complete, 0, network);
    observed.arm();
    emit(wlan_notification_acm_connection_complete, 0, {'x'});
    emit(wlan_notification_acm_connection_complete, 0, network, L"temp", wlan_connection_mode_profile);
    emit(wlan_notification_acm_connection_complete, 0, network, L"temp", wlan_connection_mode_temporary_profile, false);
    emit(wlan_notification_acm_connection_attempt_fail, 3, network);
    emit(wlan_notification_acm_connection_start, 0, {}, L"original", wlan_connection_mode_auto);
    require(!observed.read() && !observed.foreignSwitch(), "ignore stale, mismatched, and original reconnect events");
    emit(wlan_notification_acm_connection_complete, 0, network);
    require(observed.read() == 0, "only exact secured temporary completion succeeds");
    emit(wlan_notification_acm_connection_start, 0, {'x'}, L"other", wlan_connection_mode_profile);
    require(observed.foreignSwitch(), "another profile's connection transition prevents a restore takeover");
}

void verifyPairDeferrals() {
    struct Deferral {
        unsigned* completions;
        explicit operator bool() const { return completions != nullptr; }
        void Complete() { ++*completions; }
    };
    struct ClockedOperation : Operation {
        Clock::time_point deadline() const override { return Clock::time_point::max(); }
        void checkpoint() override {}
        void found(Fields) override {}
        Frame pair(Fields) override { throw Error{Internal}; }
    } operation;
    for (auto reason : {Denied, Timeout, Cancelled}) {
        unsigned views = 0, queued = 0, late = 0, cancels = 0;
        PairingInbox<int, Deferral> inbox;
        inbox.publish(1, {&views});
        try {
            finishPairing(inbox, operation, [] { return true; }, [] { return false; },
                [&] { ++cancels; }, [&](int args) {
                    require(args == 1, "one pairing request enters ceremony");
                    inbox.publish(2, {&queued});
                    throw Error{reason};
                }, [] {});
            require(false, "pairing exits on refusal, timeout or cancellation");
        } catch (const Error& e) {
            require(e.status == reason, "original pairing error is preserved");
        }
        inbox.publish(3, {&late});
        inbox.close();
        require(views == 1 && queued == 1 && late == 1 && cancels == 1, "all pairing deferrals complete once");
    }
    struct Store {
        std::optional<Intent> intent{Intent{IntentType::Gc, L"operation", {}, L"exact-GC-AEP", {}}};
        auto read() { return intent; }
        void clear() { intent.reset(); }
    } store;
    bool running = true, settle = false;
    unsigned cancelCount = 0, ticks = 0, unpairs = 0;
    auto unpair = [&](const Intent& intent) {
        quiescePairing([&] { return running; }, [&] { ++cancelCount; }, [&] {
            if (settle && ++ticks == 2) running = false;
            return settle;
        });
        require(intent.target == L"exact-GC-AEP", "retry unpairs only the AEP recorded by this operation");
        ++unpairs;
    };
    auto restore = [](const Intent&) { require(false, "GC recovery must not restore a WLAN profile"); };
    try {
        recoverPending(store, restore, unpair);
        require(false, "release must keep durable DAS intent while pairing is running");
    } catch (const Error& e) {
        require(e.status == Timeout && running && store.intent && unpairs == 0, "no early unpair on timeout");
    }
    settle = true;
    recoverPending(store, restore, unpair);
    recoverPending(store, restore, unpair);
    require(!running && cancelCount == 2 && !store.intent && unpairs == 1,
            "retry waits for quiescence, unpairs the target once and clears the record");
}
}

namespace pt {
std::unique_ptr<Platform> openPlatform(const Adapter& adapter) {
    require(adapter.front() == 0x01 && adapter[1] == 0x23 && adapter[15] == 0xba, "RFC adapter byte order");
    return std::make_unique<FakePlatform>();
}
}

static void verifyStrictStaWire(const Adapter& adapter) {
    uint64_t session = 0;
    require(pt_wfd_open(abi, adapter.data(), &session) == Ok, "open strict station fixture");
    submit(session, {RecoverSta, 1, 1});
    require(poll(session, Done, Ok, 1) == encode({Done, 1, 1}), "no pending journal has no recovery outcome");
    submit(session, {StaCheck, 2, 1});
    require(poll(session, Done, Ok, 2) == encode({Done, 2, 1, 0, Ok, {{StaAssociation, {1}}}}), "idle station preflight");
    associated = true;
    submit(session, {StaCheck, 3, 1});
    poll(session, Failed, Approval, 3);
    submit(session, {StaCheck, 4, 1, 0, Ok, {{StaAllowDisruption, {1}}}});
    require(poll(session, Done, Ok, 4) == encode({Done, 4, 1, 0, Ok, {{StaAssociation, {2}}}}),
            "authorized associated station preflight");
    associated = false;
    auto strict = sta();
    strict[Ssid] = {'D','I','R','E','C','T','-','f','i','x','t','u','r','e'};
    strict.emplace(Remote, Bytes{192,168,49,1});
    submit(session, {JoinSta, 5, 1, 0, Ok, strict}, Format);
    strict.emplace(FrequencyMhz, scalar(5745));
    auto ordinaryWithDisruption = sta();
    ordinaryWithDisruption[StaAllowDisruption] = {1};
    submit(session, {JoinSta, 5, 1, 0, Ok, ordinaryWithDisruption}, Format);
    submit(session, {JoinSta, 5, 1, 0, Ok, strict});
    const Fields evidence{{Guid, Bytes(16, 42)}, {Luid, scalar(801, 8)}, {IfIndex, scalar(15)}, {Local, {192,168,49,2}},
        {Remote, {192,168,49,1}}, {FrequencyMhz, scalar(5745)}, {StaUplinkChanged, {0}}};
    require(poll(session, Up, Ok, 5, 5) == encode({Up, 5, 1, 5, Ok, evidence}), "strict STA readiness includes evidence");
    const Fields idleRestored{{StaRecoveryOutcome, {2}}, {StaUplinkChanged, {0}}};
    submit(session, {Release, 6, 1, 5});
    require(poll(session, Done, Ok, 6, 5) == encode({Done, 6, 1, 5, Ok, idleRestored}), "idle station cleanup result");
    strict[Ssid] = {'D','I','R','E','C','T','-','f','a','i','l'};
    submit(session, {JoinSta, 7, 1, 0, Ok, strict});
    auto rejectedStrict = errorEvent({JoinSta, 7, 1}, Failed, {Auth, 3, finalWlanReason});
    rejectedStrict.fields.insert(idleRestored.begin(), idleRestored.end());
    require(poll(session, Failed, Auth, 7) == encode(rejectedStrict), "failed join reports exact cleanup and WLAN reason");
    strict[Ssid] = {'D','I','R','E','C','T','-','f','i','x','t','u','r','e'};
    submit(session, {JoinSta, 8, 1, 0, Ok, strict});
    poll(session, Up, Ok, 8, 8);
    drop = true;
    require(poll(session, Lost, GroupLost, 8, 8) == encode({Lost, 8, 1, 8, GroupLost,
        {{StaRecoveryOutcome, {4}}, {StaUplinkChanged, {0}}}}), "strict lease loss reports recovery in progress");
    drop = false;
    submit(session, {Release, 9, 1, 8});
    require(poll(session, Failed, GroupLost, 9, 8) == encode({Failed, 9, 1, 8, GroupLost, idleRestored}),
            "release after loss retains both the failure and cleanup status");
    const auto beforeCancel = starts[0].load();
    stall = true;
    submit(session, {JoinSta, 10, 2, 0, Ok, strict});
    const auto awaitStart = Clock::now() + 1s;
    while (starts[0] == beforeCancel && Clock::now() < awaitStart) std::this_thread::sleep_for(2ms);
    require(starts[0] > beforeCancel, "strict association is active before cancellation");
    submit(session, {Cancel, 11, 2, 0, Ok, {{Target, scalar(10, 8)}}});
    poll(session, Done, Ok, 11);
    require(poll(session, Failed, Cancelled, 10) == encode({Failed, 10, 2, 0, Cancelled, idleRestored}),
            "cancelled strict join carries final cleanup fields");
    stall = false;
    associated = true;
    strict[StaAllowDisruption] = {1};
    submit(session, {JoinSta, 12, 3, 0, Ok, strict});
    auto changedEvidence = evidence;
    changedEvidence[StaUplinkChanged] = {1};
    require(poll(session, Up, Ok, 12, 12) == encode({Up, 12, 3, 12, Ok, changedEvidence}),
            "associated station reports actual uplink disruption");
    submit(session, {Release, 13, 3, 12});
    require(poll(session, Done, Ok, 13, 12) == encode({Done, 13, 3, 12, Ok,
        {{StaRecoveryOutcome, {1}}, {StaUplinkChanged, {1}}}}), "associated station reports restored uplink");
    associated = false;
    require(pt_wfd_close(session) == Ok, "close strict station fixture");
}

int main(int argc, char** argv) {
    Adapter adapter{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0x98, 0x76, 0x54, 0x32, 0x10, 0xba};
    if (argc == 2 && std::string_view(argv[1]) == "--strict-sta") {
        verifyStrictStaPolicy();
        verifyStrictStaWire(adapter);
        return 0;
    }
    verifyGcDualStack();
    verifyRecovery();
    verifyApReferences();
    std::fprintf(stderr, "Validating frame and open\n");
    verifyStaTransitions();
    verifyPairDeferrals();
    const auto query = encode({Query, 1, 1});
    require(wfd_c_read_query(query.data(), static_cast<uint32_t>(query.size())), "C golden QUERY");
    uint64_t session = 0;
    require(pt_wfd_open(abi, adapter.data(), &session) == Ok && session > 0, "open fake physical adapter");
    std::cout << "Validating queue, recovery and cancellation" << std::endl;
    submit(session, {Query, 1, 1});
    const auto caps = poll(session, Caps, Ok, 1);
    std::array<uint8_t, 47> cCaps{};
    wfd_c_write_caps(cCaps.data());
    require(std::ranges::equal(caps, cCaps), "C golden CAPS");
    submit(session, {Query, 1, 1}, Stale);
    auto malformed = query;
    malformed[0]--;
    require(pt_wfd_submit(session, malformed.data(), static_cast<uint32_t>(malformed.size())) == Format, "bad length");
    malformed = query;
    malformed[6] = 0;
    require(pt_wfd_submit(session, malformed.data(), static_cast<uint32_t>(malformed.size())) == Version,
            "older minor header is rejected");
    malformed = query;
    malformed[8] = 63;
    require(pt_wfd_submit(session, malformed.data(), static_cast<uint32_t>(malformed.size())) == Format, "closed enum");
    malformed = encode({JoinGc, 2, 1, 0, Ok, {{Aep, {0xed, 0xa0, 0x80}}, {Consent, {1}}, {Remaining, scalar(2000)}}});
    require(pt_wfd_submit(session, malformed.data(), static_cast<uint32_t>(malformed.size())) == Format, "invalid UTF-8");
    submit(session, {JoinSta, 2, 1, 0, Ok, sta()});
    poll(session, Failed, Approval, 2);
    require(starts[0] == 0, "recover before first mutation");
    submit(session, {Recover, 3, 1});
    poll(session, Done, Ok, 3);
    stall = true;
    submit(session, {JoinSta, 4, 1, 0, Ok, sta()});
    submit(session, {JoinSta, 4, 1, 0, Ok, sta()});
    auto changed = sta();
    changed[Ssid] = {'x'};
    submit(session, {JoinSta, 4, 1, 0, Ok, changed}, Format);
    submit(session, {Cancel, 5, 1, 0, Ok, {{Target, scalar(4, 8)}}});
    poll(session, Done, Ok, 5);
    poll(session, Failed, Cancelled, 4);
    stall = false;
    submit(session, {JoinSta, 6, 2, 0, Ok, sta()});
    poll(session, Up, Ok, 6, 6);
    submit(session, {Release, 7, 1, 6});
    poll(session, Failed, Stale, 7, 6);
    submit(session, {Release, 8, 2, 6});
    poll(session, Done, Ok, 8, 6);
    submit(session, {StartAp, 9, 3, 0, Ok, {{Consent, {1}}, {Remaining, scalar(3000)}}});
    const auto group = poll(session, Up, Ok, 9, 9);
    const auto reported = std::span(group).last(7);
    require(reported[0] == FrequencyMhz && number(reported.last(4)) == 5745,
        "GO lease reports the observed channel 149");
    require(legacyGroupFrequency(44) == 5220 && legacyGroupFrequency(0) == 0,
        "known and unavailable operating frequencies");
    drop = true;
    poll(session, Lost, GroupLost, 9, 9);
    drop = false;
    require(releases[1] == 1, "lost AP releases once");
    std::cout << "Validating pairing responses and close" << std::endl;
    submit(session, {Release, 10, 3, 9});
    poll(session, Failed, GroupLost, 10, 9);
    submit(session, {FindGc, 11, 4, 0, Ok, {{Remaining, scalar(3000)}}});
    poll(session, Found, Ok, 11);
    poll(session, ScanEnd, Ok, 11);
    stall = true;
    submit(session, {JoinGc, 12, 4, 0, Ok, {{Aep, {'i', 'd'}}, {Consent, {1}}, {Remaining, scalar(3000)}}});
    const Fields answer{{Consent, {1}}, {Target, scalar(12, 8)}, {Pin, {'1', '2', '3', '4'}}};
    submit(session, {Answer, 13, 4, 0, Ok, answer}, Stale);
    stall = false;
    poll(session, Ceremony, Ok, 12);
    submit(session, {Answer, 13, 4, 0, Ok, {{Consent, {1}}, {Target, scalar(12, 8)}}}, Format);
    submit(session, {Answer, 13, 5, 0, Ok, answer}, Stale);
    submit(session, {Answer, 14, 4, 0, Ok, answer});
    submit(session, {Answer, 15, 4, 0, Ok, answer}, Stale);
    poll(session, Done, Ok, 14);
    poll(session, Up, Ok, 12, 12);
    submit(session, {Answer, 15, 4, 0, Ok, answer}, Stale);
    submit(session, {Release, 15, 4, 12});
    poll(session, Done, Ok, 15, 12);
    stall = true;
    const auto baselineStarts = starts[0].load();
    submit(session, {JoinSta, 16, 5, 0, Ok, sta()});
    const auto runningDeadline = Clock::now() + 1s;
    while (starts[0] == baselineStarts && Clock::now() < runningDeadline) std::this_thread::sleep_for(1ms);
    require(starts[0] == baselineStarts + 1, "STA mutation entered platform before filling queue");
    for (uint64_t id = 17; id < 29; ++id) submit(session, {Query, id, 5});
    submit(session, {JoinSta, 29, 5, 0, Ok, sta()});
    submit(session, {Query, 30, 5}, Quota);
    submit(session, {Cancel, 30, 5, 0, Ok, {{Target, scalar(29, 8)}}});
    submit(session, {Cancel, 31, 5, 0, Ok, {{Target, scalar(16, 8)}}});
    poll(session, Done, Ok, 30);
    poll(session, Failed, Cancelled, 29);
    poll(session, Done, Ok, 31);
    poll(session, Failed, Cancelled, 16);
    for (uint64_t id = 17; id < 29; ++id) poll(session, Caps, Ok, id);
    require(starts[0] == baselineStarts + 1, "cancelled queued STA never reached the platform");
    stall = false;
    uint32_t size = 99;
    require(pt_wfd_poll(session, 0, nullptr, 0, &size) == Timeout && size == 0, "poll timeout");
    auto blocked = std::async(std::launch::async, [session] {
        uint32_t received = 99;
        return pt_wfd_poll(session, 5000, nullptr, 0, &received);
    });
    require(pt_wfd_close(session) == Ok && blocked.get() == Cancelled, "close wakes poll");
    require(pt_wfd_close(session) == Cancelled && releases[2] == 1, "close releases GC once");
    require(recoveries == 1 && releases[1] == 1, "operation accounting");
    require(pt_wfd_open(abi, adapter.data(), &session) == Ok, "open notification and scope fixture");
    submit(session, {Recover, 1, 1});
    poll(session, Done, Ok, 1);
    auto successful = sta();
    successful[Ssid] = {'a'};
    submit(session, {JoinSta, 2, 1, 0, Ok, successful});
    poll(session, Up, Ok, 2, 2);
    submit(session, {Release, 3, 1, 2});
    poll(session, Done, Ok, 3, 2);
    auto rejected = sta();
    rejected[Ssid] = {'f'};
    submit(session, {JoinSta, 4, 2, 0, Ok, rejected});
    const auto failed = poll(session, Failed, Unreachable, 4);
    const auto expectedReason = encode({Failed, 4, 2, 0, Unreachable,
                                      {{ErrorDomain, {3}}, {ErrorValue, scalar(finalWlanReason)}}});
    require(failed == expectedReason, "FAILED carries WLAN domain 3 and the final raw reason");

    uint64_t id = 5;
    for (const auto* scenario : {"scope0", "scope1", "bare0", "bare1", "conflict0", "conflict1",
                                 "pair0", "lookup1", "mismatch1", "missing1"}) {
        const std::string name(scenario);
        submit(session, {JoinGc, id, 3, 0, Ok,
                         {{Aep, Bytes(name.begin(), name.end())}, {Consent, {1}}, {Remaining, scalar(3000)}}});
        if (name.starts_with("scope")) {
            const Fields fields{{Guid, Bytes(16, 42)}, {Luid, scalar(22, 8)}, {IfIndex, scalar(9)},
                                {Local, {0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}},
                                {Remote, {0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}}};
            require(poll(session, Up, Ok, id, id) == encode({Up, id, 3, id, Ok, fields}),
                    "UP exports the scoped interface index and LUID independent of iteration order");
            const auto lease = id++;
            submit(session, {Release, id, 3, lease});
            poll(session, Done, Ok, id, lease);
        } else {
            const bool unavailable = name.starts_with("lookup") || name.starts_with("missing");
            const auto failure = poll(session, Failed, unavailable ? Interface : Endpoint, id);
            require(number(std::span(failure).subspan(12, 4)) == (unavailable ? 26 : 3),
                    "wire status distinguishes a failed GUID lookup from conflicting adapter evidence");
            require(pt_wfd_poll(session, 0, nullptr, 0, &size) == Timeout && size == 0,
                    "failed endpoint never publishes UP");
        }
        ++id;
    }
    require(pt_wfd_close(session) == Ok, "close notification and scope fixture");
    require(pt_wfd_open(abi, adapter.data(), &session) == Ok, "open fresh group-owner session");
    const auto previousRecoveries = recoveries.load();
    submit(session, {StartAp, 1, 1, 0, Ok, {{Consent, {1}}, {Remaining, scalar(3000)}}});
    poll(session, Up, Ok, 1, 1);
    submit(session, {Release, 2, 1, 1});
    poll(session, Done, Ok, 2, 1);
    require(pt_wfd_close(session) == Ok && recoveries == previousRecoveries,
            "a concurrent GO starts and releases without restoring the original WLAN");

    std::cout << "C/C++ ABI and fake Windows operation lifecycle PASS\n";
}
