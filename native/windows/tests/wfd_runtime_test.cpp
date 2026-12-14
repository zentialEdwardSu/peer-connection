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

extern "C" int wfd_c_submit_query(uint64_t, const pt_wfd_frame*);
extern "C" void wfd_c_write_caps(pt_wfd_frame*);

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
    fields.remote = buffer<pt_wfd_address>(selected->remote);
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
            request.fields.sta_allow_disruption != 0, true);
        return {.sta_association = static_cast<uint32_t>(admission)};
    }
    Fields staStatus() const override {
        if (!strict_) return {};
        return {.sta_recovery_outcome = cleaned_ ? (changed_ ? 1u : 2u) : 0u,
                .sta_uplink_changed = changed_ ? 2u : 1u};
    }
    void start(const Frame& request, Operation& operation, Fields& fields) override {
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
        fields.luid = 801;
        fields.if_index = 15;
        std::ranges::fill(fields.guid, 42);
        fields.local = buffer<pt_wfd_address>({127, 0, 0, 1});
        if (strict_) {
            if (text(request.fields.ssid) == "DIRECT-fail") throw Error{Auth, 3, finalWlanReason};
            fields.local = buffer<pt_wfd_address>({192, 168, 49, 2});
            fields.remote = buffer<pt_wfd_address>({192, 168, 49, 1});
            fields.frequency_mhz = 5745;
        }
        if (slot == 1) {
            fields.ssid = buffer<pt_wfd_ssid>({'s'});
            fields.pass = buffer<pt_wfd_pass>(Bytes(32, 't'));
            fields.frequency_mhz = legacyGroupFrequency(149);
        }
        if (slot == 0 && !strict_ && text(request.fields.ssid) != "s")
            fields = fixtureSta(operation, text(request.fields.ssid) == "f", fields);
        if (slot == 2) {
            const auto aep = text(request.fields.aep);
            if (request.fields.system_pairing) {
                require(text(request.fields.ssid) == "DIRECT-AB" && request.fields.frequency_mhz == 5745 &&
                        request.fields.remaining_ms == 5000 && request.fields.consent == 1 &&
                        std::ranges::equal(bytes(request.fields.remote), std::array<uint8_t, 4>{192, 168, 49, 1}) &&
                        (request.id == 1 ? aep.empty() : aep == "id"),
                        "typed system pairing preserves endpoint and consent");
                fields.remote = request.fields.remote;
                return;
            }
            if (aep != "id") {
                fields = fixtureGc(std::string(aep));
                return;
            }
            pt_wfd_pin pin{};
            if (!operation.pair({.pair_kind = 3, .aep = request.fields.aep}, pin)) throw Error{Denied};
            require(text(pin) == "1234", "pairing receives the PIN through the typed output");
            fields.remote = buffer<pt_wfd_address>({127, 0, 0, 2});
        }
    }
    void scan(const Frame&, Operation& operation) override { operation.found({.aep = buffer<pt_wfd_aep>({'i', 'd'})}); }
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
    require(pt_wfd_submit_v2(session, &frame) == status, "submit status");
}

Frame poll(uint64_t session, Kind kind, Status terminal, uint64_t id, uint64_t lease = 0) {
    Frame out{};
    require(pt_wfd_poll_v2(session, 1000, &out) == Ok, "consume event");
    require(out.kind == kind && out.status == terminal, "event kind or status");
    require(out.id == id && out.lease == lease, "event correlation");
    return out;
}

Fields sta() {
    return {.remaining_ms = 3000, .consent = 1, .ssid = buffer<pt_wfd_ssid>({'s'}),
            .pass = buffer<pt_wfd_pass>(Bytes(8, 'p'))};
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
        void found(const Fields&) override {}
        bool pair(const Fields&, pt_wfd_pin&) override { throw Error{Internal}; }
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

static void verifyStrictStaAbi(const Adapter& adapter) {
    uint64_t session = 0;
    require(pt_wfd_open(abi, adapter.data(), &session) == Ok, "open strict station fixture");
    submit(session, frame(RecoverSta, 1, 1));
    require(sameFrame(poll(session, Done, Ok, 1), frame(Done, 1, 1)), "no pending journal has no recovery outcome");
    submit(session, frame(StaCheck, 2, 1));
    require(sameFrame(poll(session, Done, Ok, 2), frame(Done, 2, 1, 0, Ok, {.sta_association = 1})),
            "idle station preflight");
    associated = true;
    submit(session, frame(StaCheck, 3, 1));
    poll(session, Failed, Approval, 3);
    submit(session, frame(StaCheck, 4, 1, 0, Ok, {.sta_allow_disruption = 1}));
    require(sameFrame(poll(session, Done, Ok, 4), frame(Done, 4, 1, 0, Ok, {.sta_association = 2})),
            "authorized associated station preflight");
    associated = false;
    auto strict = sta();
    strict.ssid = buffer<pt_wfd_ssid>(std::string_view("DIRECT-fixture"));
    strict.remote = buffer<pt_wfd_address>({192, 168, 49, 1});
    submit(session, frame(JoinSta, 5, 1, 0, Ok, strict), Format);
    strict.frequency_mhz = 5745;
    auto ordinaryWithDisruption = sta();
    ordinaryWithDisruption.sta_allow_disruption = 1;
    submit(session, frame(JoinSta, 5, 1, 0, Ok, ordinaryWithDisruption), Format);
    submit(session, frame(JoinSta, 5, 1, 0, Ok, strict));
    Fields evidence{.luid = 801, .if_index = 15, .frequency_mhz = 5745, .sta_uplink_changed = 1,
        .local = buffer<pt_wfd_address>({192, 168, 49, 2}), .remote = buffer<pt_wfd_address>({192, 168, 49, 1})};
    std::ranges::fill(evidence.guid, 42);
    require(sameFrame(poll(session, Up, Ok, 5, 5), frame(Up, 5, 1, 5, Ok, evidence)),
            "strict STA readiness includes evidence");
    const Fields idleRestored{.sta_recovery_outcome = 2, .sta_uplink_changed = 1};
    submit(session, frame(Release, 6, 1, 5));
    require(sameFrame(poll(session, Done, Ok, 6, 5), frame(Done, 6, 1, 5, Ok, idleRestored)),
            "idle station cleanup result");
    strict.ssid = buffer<pt_wfd_ssid>(std::string_view("DIRECT-fail"));
    submit(session, frame(JoinSta, 7, 1, 0, Ok, strict));
    auto rejectedStrict = idleRestored;
    rejectedStrict.error_domain = 3;
    rejectedStrict.error_value = finalWlanReason;
    require(sameFrame(poll(session, Failed, Auth, 7), frame(Failed, 7, 1, 0, Auth, rejectedStrict)),
            "failed join reports exact cleanup and WLAN reason");
    strict.ssid = buffer<pt_wfd_ssid>(std::string_view("DIRECT-fixture"));
    submit(session, frame(JoinSta, 8, 1, 0, Ok, strict));
    poll(session, Up, Ok, 8, 8);
    drop = true;
    require(sameFrame(poll(session, Lost, GroupLost, 8, 8), frame(Lost, 8, 1, 8, GroupLost,
        {.sta_recovery_outcome = 4, .sta_uplink_changed = 1})), "strict lease loss reports recovery in progress");
    drop = false;
    submit(session, frame(Release, 9, 1, 8));
    require(sameFrame(poll(session, Failed, GroupLost, 9, 8), frame(Failed, 9, 1, 8, GroupLost, idleRestored)),
            "release after loss retains both the failure and cleanup status");
    const auto beforeCancel = starts[0].load();
    stall = true;
    submit(session, frame(JoinSta, 10, 2, 0, Ok, strict));
    const auto awaitStart = Clock::now() + 1s;
    while (starts[0] == beforeCancel && Clock::now() < awaitStart) std::this_thread::sleep_for(2ms);
    require(starts[0] > beforeCancel, "strict association is active before cancellation");
    submit(session, frame(Cancel, 11, 2, 0, Ok, {.target = 10}));
    poll(session, Done, Ok, 11);
    require(sameFrame(poll(session, Failed, Cancelled, 10), frame(Failed, 10, 2, 0, Cancelled, idleRestored)),
            "cancelled strict join carries final cleanup fields");
    stall = false;
    associated = true;
    strict.sta_allow_disruption = 1;
    submit(session, frame(JoinSta, 12, 3, 0, Ok, strict));
    auto changedEvidence = evidence;
    changedEvidence.sta_uplink_changed = 2;
    require(sameFrame(poll(session, Up, Ok, 12, 12), frame(Up, 12, 3, 12, Ok, changedEvidence)),
            "associated station reports actual uplink disruption");
    submit(session, frame(Release, 13, 3, 12));
    require(sameFrame(poll(session, Done, Ok, 13, 12), frame(Done, 13, 3, 12, Ok,
        {.sta_recovery_outcome = 1, .sta_uplink_changed = 2})), "associated station reports restored uplink");
    associated = false;
    require(pt_wfd_close(session) == Ok, "close strict station fixture");
}

static void verifyMalformedInput(uint64_t session) {
    require(pt_wfd_submit_v2(session, nullptr) == Format, "null request");
    require(pt_wfd_poll_v2(session, 0, nullptr) == Format, "null event output");
    const auto verifyCapacity = [&](auto member) {
        auto malformed = frame(Query, 2, 1);
        auto& field = malformed.fields.*member;
        field.len = static_cast<uint32_t>(std::size(field.data) + 1);
        submit(session, malformed, Format);
    };
    verifyCapacity(&Fields::ssid);
    verifyCapacity(&Fields::pass);
    verifyCapacity(&Fields::aep);
    verifyCapacity(&Fields::name);
    verifyCapacity(&Fields::pin);
    verifyCapacity(&Fields::local);
    verifyCapacity(&Fields::remote);
    auto malformed = frame(Query, 2, 1);
    malformed.kind = 63;
    submit(session, malformed, Format);
    submit(session, frame(Query, 2, 1, 0, Ok, {.modes = 1}), Format);
    submit(session, frame(JoinGc, 2, 1, 0, Ok, {.remaining_ms = 2000, .consent = 1,
        .aep = buffer<pt_wfd_aep>({0xed, 0xa0, 0x80})}), Format);
}

static void verifyPairingRequests(const Adapter& adapter) {
    uint64_t session = 0;
    require(pt_wfd_open(abi, adapter.data(), &session) == Ok, "open system-pairing fixture");
    Fields fields{.frequency_mhz = 5745, .remaining_ms = 5000, .consent = 1, .system_pairing = 1,
        .ssid = buffer<pt_wfd_ssid>(std::string_view("DIRECT-AB")),
        .remote = buffer<pt_wfd_address>({192, 168, 49, 1})};
    submit(session, frame(JoinGc, 1, 1, 0, Ok, fields));
    poll(session, Up, Ok, 1, 1);
    submit(session, frame(Release, 2, 1, 1));
    poll(session, Done, Ok, 2, 1);
    fields.aep = buffer<pt_wfd_aep>({'i', 'd'});
    submit(session, frame(JoinGc, 3, 1, 0, Ok, fields));
    poll(session, Up, Ok, 3, 3);
    submit(session, frame(Release, 4, 1, 3));
    poll(session, Done, Ok, 4, 3);
    fields.pass = buffer<pt_wfd_pass>(Bytes(8, 'x'));
    submit(session, frame(JoinGc, 5, 1, 0, Ok, fields), Format);

    submit(session, frame(JoinGc, 5, 1, 0, Ok, {.remaining_ms = 3000, .consent = 1,
        .aep = buffer<pt_wfd_aep>({'i', 'd'})}));
    require(sameFrame(poll(session, Ceremony, Ok, 5), frame(Ceremony, 5, 1, 0, Ok,
        {.pair_kind = 3, .aep = buffer<pt_wfd_aep>({'i', 'd'})})), "ceremony reports the typed pairing kind and AEP");
    submit(session, frame(Answer, 6, 1, 0, Ok, {.target = 5, .pin = buffer<pt_wfd_pin>({'1', '2', '3', '4'})}), Format);
    submit(session, frame(Answer, 6, 1, 0, Ok, {.target = 5}));
    poll(session, Done, Ok, 6);
    poll(session, Failed, Denied, 5);
    require(pt_wfd_close(session) == Ok, "close pairing fixture after refusal");
}

int main(int argc, char** argv) {
    Adapter adapter{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0x98, 0x76, 0x54, 0x32, 0x10, 0xba};
    if (argc == 2 && std::string_view(argv[1]) == "--strict-sta") {
        verifyStrictStaPolicy();
        verifyStrictStaAbi(adapter);
        return 0;
    }
    verifyGcDualStack();
    verifyRecovery();
    verifyApReferences();
    std::fprintf(stderr, "Validating frame and open\n");
    verifyStaTransitions();
    verifyPairDeferrals();
    const auto query = frame(Query, 1, 1);
    uint64_t session = 0;
    require(pt_wfd_open(abi, adapter.data(), &session) == Ok && session > 0, "open fake physical adapter");
    std::cout << "Validating queue, recovery and cancellation" << std::endl;
    require(wfd_c_submit_query(session, &query), "C consumer submits typed query");
    const auto caps = poll(session, Caps, Ok, 1);
    Frame cCaps{};
    wfd_c_write_caps(&cCaps);
    require(sameFrame(caps, cCaps), "C consumer populates the expected capabilities");
    submit(session, query, Stale);
    verifyMalformedInput(session);
    submit(session, frame(JoinSta, 2, 1, 0, Ok, sta()));
    poll(session, Failed, Approval, 2);
    require(starts[0] == 0, "recover before first mutation");
    submit(session, frame(Recover, 3, 1));
    poll(session, Done, Ok, 3);
    stall = true;
    submit(session, frame(JoinSta, 4, 1, 0, Ok, sta()));
    submit(session, frame(JoinSta, 4, 1, 0, Ok, sta()));
    auto changed = sta();
    changed.ssid = buffer<pt_wfd_ssid>({'x'});
    submit(session, frame(JoinSta, 4, 1, 0, Ok, changed), Format);
    submit(session, frame(Cancel, 5, 1, 0, Ok, {.target = 4}));
    poll(session, Done, Ok, 5);
    poll(session, Failed, Cancelled, 4);
    stall = false;
    submit(session, frame(JoinSta, 6, 2, 0, Ok, sta()));
    poll(session, Up, Ok, 6, 6);
    submit(session, frame(Release, 7, 1, 6));
    poll(session, Failed, Stale, 7, 6);
    submit(session, frame(Release, 8, 2, 6));
    poll(session, Done, Ok, 8, 6);
    submit(session, frame(StartAp, 9, 3, 0, Ok, {.remaining_ms = 3000, .consent = 1}));
    const auto group = poll(session, Up, Ok, 9, 9);
    require(group.fields.frequency_mhz == 5745,
        "GO lease reports the observed channel 149");
    require(legacyGroupFrequency(44) == 5220 && legacyGroupFrequency(0) == 0,
        "known and unavailable operating frequencies");
    drop = true;
    poll(session, Lost, GroupLost, 9, 9);
    drop = false;
    require(releases[1] == 1, "lost AP releases once");
    std::cout << "Validating pairing responses and close" << std::endl;
    submit(session, frame(Release, 10, 3, 9));
    poll(session, Failed, GroupLost, 10, 9);
    submit(session, frame(FindGc, 11, 4, 0, Ok, {.remaining_ms = 3000}));
    require(sameFrame(poll(session, Found, Ok, 11), frame(Found, 11, 4, 0, Ok,
        {.aep = buffer<pt_wfd_aep>({'i', 'd'})})), "discovery reports the typed AEP");
    poll(session, ScanEnd, Ok, 11);
    stall = true;
    submit(session, frame(JoinGc, 12, 4, 0, Ok, {.remaining_ms = 3000, .consent = 1,
        .aep = buffer<pt_wfd_aep>({'i', 'd'})}));
    const Fields answer{.target = 12, .consent = 1, .pin = buffer<pt_wfd_pin>({'1', '2', '3', '4'})};
    submit(session, frame(Answer, 13, 4, 0, Ok, answer), Stale);
    stall = false;
    poll(session, Ceremony, Ok, 12);
    submit(session, frame(Answer, 13, 4, 0, Ok, {.target = 12, .consent = 1}), Format);
    submit(session, frame(Answer, 13, 5, 0, Ok, answer), Stale);
    submit(session, frame(Answer, 14, 4, 0, Ok, answer));
    submit(session, frame(Answer, 15, 4, 0, Ok, answer), Stale);
    poll(session, Done, Ok, 14);
    poll(session, Up, Ok, 12, 12);
    submit(session, frame(Answer, 15, 4, 0, Ok, answer), Stale);
    submit(session, frame(Release, 15, 4, 12));
    poll(session, Done, Ok, 15, 12);
    stall = true;
    const auto baselineStarts = starts[0].load();
    submit(session, frame(JoinSta, 16, 5, 0, Ok, sta()));
    const auto runningDeadline = Clock::now() + 1s;
    while (starts[0] == baselineStarts && Clock::now() < runningDeadline) std::this_thread::sleep_for(1ms);
    require(starts[0] == baselineStarts + 1, "STA mutation entered platform before filling queue");
    for (uint64_t id = 17; id < 29; ++id) submit(session, frame(Query, id, 5));
    submit(session, frame(JoinSta, 29, 5, 0, Ok, sta()));
    submit(session, frame(Query, 30, 5), Quota);
    submit(session, frame(Cancel, 30, 5, 0, Ok, {.target = 29}));
    submit(session, frame(Cancel, 31, 5, 0, Ok, {.target = 16}));
    poll(session, Done, Ok, 30);
    poll(session, Failed, Cancelled, 29);
    poll(session, Done, Ok, 31);
    poll(session, Failed, Cancelled, 16);
    for (uint64_t id = 17; id < 29; ++id) poll(session, Caps, Ok, id);
    require(starts[0] == baselineStarts + 1, "cancelled queued STA never reached the platform");
    stall = false;
    auto out = caps;
    require(pt_wfd_poll_v2(session, 0, &out) == Timeout && sameFrame(out, {}), "poll timeout clears output");
    auto blocked = std::async(std::launch::async, [session] {
        auto received = frame(Caps, 99, 99, 0, Ok, {.modes = 99});
        const auto result = pt_wfd_poll_v2(session, 5000, &received);
        require(sameFrame(received, {}), "cancelled poll clears output");
        return result;
    });
    int32_t concurrent = Timeout;
    const auto pollDeadline = Clock::now() + 1s;
    while (concurrent == Timeout && Clock::now() < pollDeadline) {
        out = caps;
        concurrent = pt_wfd_poll_v2(session, 0, &out);
        std::this_thread::sleep_for(1ms);
    }
    require(concurrent == Busy && sameFrame(out, {}), "concurrent poll sees the active waiter and clears output");
    require(pt_wfd_close(session) == Ok && blocked.get() == Cancelled, "close wakes poll");
    require(pt_wfd_close(session) == Cancelled && releases[2] == 1, "close releases GC once");
    require(recoveries == 1 && releases[1] == 1, "operation accounting");
    require(pt_wfd_open(abi, adapter.data(), &session) == Ok, "open notification and scope fixture");
    submit(session, frame(Recover, 1, 1));
    poll(session, Done, Ok, 1);
    auto successful = sta();
    successful.ssid = buffer<pt_wfd_ssid>({'a'});
    submit(session, frame(JoinSta, 2, 1, 0, Ok, successful));
    poll(session, Up, Ok, 2, 2);
    submit(session, frame(Release, 3, 1, 2));
    poll(session, Done, Ok, 3, 2);
    auto rejected = sta();
    rejected.ssid = buffer<pt_wfd_ssid>({'f'});
    submit(session, frame(JoinSta, 4, 2, 0, Ok, rejected));
    const auto failed = poll(session, Failed, Unreachable, 4);
    const auto expectedReason = frame(Failed, 4, 2, 0, Unreachable,
        {.error_domain = 3, .error_value = finalWlanReason});
    require(sameFrame(failed, expectedReason), "FAILED carries WLAN domain 3 and the final raw reason");

    uint64_t id = 5;
    for (const auto* scenario : {"scope0", "scope1", "bare0", "bare1", "conflict0", "conflict1",
                                 "pair0", "lookup1", "mismatch1", "missing1"}) {
        const std::string name(scenario);
        submit(session, frame(JoinGc, id, 3, 0, Ok,
            {.remaining_ms = 3000, .consent = 1, .aep = buffer<pt_wfd_aep>(name)}));
        if (name.starts_with("scope")) {
            Fields fields{.luid = 22, .if_index = 9,
                .local = buffer<pt_wfd_address>({0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}),
                .remote = buffer<pt_wfd_address>({0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2})};
            std::ranges::fill(fields.guid, 42);
            require(sameFrame(poll(session, Up, Ok, id, id), frame(Up, id, 3, id, Ok, fields)),
                    "UP exports the scoped interface index and LUID independent of iteration order");
            const auto lease = id++;
            submit(session, frame(Release, id, 3, lease));
            poll(session, Done, Ok, id, lease);
        } else {
            const bool unavailable = name.starts_with("lookup") || name.starts_with("missing");
            const auto failure = poll(session, Failed, unavailable ? Interface : Endpoint, id);
            require(failure.status == (unavailable ? 26u : 3u),
                    "ABI status distinguishes a failed GUID lookup from conflicting adapter evidence");
            out = failure;
            require(pt_wfd_poll_v2(session, 0, &out) == Timeout && sameFrame(out, {}),
                    "failed endpoint never publishes UP");
        }
        ++id;
    }
    require(pt_wfd_close(session) == Ok, "close notification and scope fixture");
    require(pt_wfd_open(abi, adapter.data(), &session) == Ok, "open fresh group-owner session");
    const auto previousRecoveries = recoveries.load();
    submit(session, frame(StartAp, 1, 1, 0, Ok, {.remaining_ms = 3000, .consent = 1}));
    poll(session, Up, Ok, 1, 1);
    submit(session, frame(Release, 2, 1, 1));
    poll(session, Done, Ok, 2, 1);
    require(pt_wfd_close(session) == Ok && recoveries == previousRecoveries,
            "a concurrent GO starts and releases without restoring the original WLAN");

    verifyPairingRequests(adapter);
    std::cout << "C/C++ ABI and fake Windows operation lifecycle PASS\n";
}
