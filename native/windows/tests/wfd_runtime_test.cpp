#include "pt_wfd.h"
#include "pt_wfd_platform.hpp"
#include "pt_wfd_ap_clients.hpp"
#include "pt_wfd_interface.hpp"
#include "pt_wfd_pairing.hpp"
#include "pt_wfd_recovery.hpp"
#include "pt_wfd_wlan_notification.hpp"

#include <cstdlib>
#include <iostream>
#include <optional>
#include <thread>
#include <tuple>

extern "C" int wfd_c_read_capabilities(void*);

namespace {
using namespace pt;
using namespace std::chrono_literals;
constexpr Adapter adapterBytes{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
                               0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0xba};
unsigned releases = 0;
unsigned recoveries = 0;
bool drop = false;
bool associated = false;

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
    Fields staCheck(bool allowDisruption) override {
        const auto admission = staAdmission(associated ? StaConnection::Original : StaConnection::Disconnected,
            allowDisruption, true);
        return {.sta_association = static_cast<uint32_t>(admission)};
    }
    Fields staStatus() const noexcept override {
        if (!strict_) return {};
        const auto outcome = cleaned_ ? (changed_ ? 1u : 2u) : lost_ ? 4u : 0u;
        return {.sta_recovery_outcome = outcome, .sta_uplink_changed = changed_ ? 2u : 1u};
    }
    void joinSta(const Fields& request, Operation& operation, Fields& result) override {
        begin(operation, result);
        strict_ = request.remote.len != 0;
        changed_ = strict_ && associated;
        const auto ssid = text(request.ssid);
        if (ssid == "DIRECT-wait") {
            for (;;) {
                operation.checkpoint();
                std::this_thread::sleep_for(1ms);
            }
        }
        if (strict_) {
            if (ssid == "DIRECT-fail") throw Error{Auth, 3, finalWlanReason};
            result.local = buffer<pt_wfd_address>({192, 168, 49, 2});
            result.remote = buffer<pt_wfd_address>({192, 168, 49, 1});
            result.frequency_mhz = 5745;
        } else if (ssid != "s") {
            result = fixtureSta(operation, ssid == "f", result);
        }
    }
    void startAp(Operation& operation, Fields& result) override {
        begin(operation, result);
        result.ssid = buffer<pt_wfd_ssid>({'s'});
        result.pass = buffer<pt_wfd_pass>(Bytes(32, 't'));
        result.frequency_mhz = legacyGroupFrequency(149);
    }
    void joinGc(const Fields& request, Operation& operation, Fields& result) override {
        begin(operation, result);
        const auto aep = text(request.aep);
        if (request.system_pairing && request.ssid.len) {
            require(text(request.ssid) == "DIRECT-AB" && request.frequency_mhz == 5745 &&
                    request.consent == 1 && aep == "id" &&
                    std::ranges::equal(bytes(request.remote), std::array<uint8_t, 4>{192, 168, 49, 1}),
                    "typed system pairing preserves endpoint and consent");
            result.remote = request.remote;
        } else if (aep == "id") {
            pt_wfd_pin pin{};
            if (!operation.pair({.pair_kind = 3, .aep = request.aep}, pin)) throw Error{Denied};
            require(text(pin) == "1234", "pairing receives the caller PIN");
            result.remote = buffer<pt_wfd_address>({127, 0, 0, 2});
        } else if (aep == "wait") {
            for (;;) {
                operation.checkpoint();
                std::this_thread::sleep_for(1ms);
            }
        } else {
            result = fixtureGc(std::string(aep));
        }
    }
    void scan(const Fields&, Operation& operation) override {
        operation.checkpoint();
        operation.found({.aep = buffer<pt_wfd_aep>({'i', 'd'})});
    }
    void refresh() override {
        if (drop) {
            lost_ = true;
            throw Error{GroupLost};
        }
    }
    void release() override {
        if (active_) ++releases;
        if (strict_) cleaned_ = true;
        active_ = false;
    }
    void close() override { release(); }
private:
    void begin(Operation& operation, Fields& result) {
        operation.checkpoint();
        active_ = true;
        strict_ = changed_ = cleaned_ = lost_ = false;
        result.luid = 801;
        result.if_index = 15;
        std::ranges::fill(result.guid, 42);
        result.local = buffer<pt_wfd_address>({127, 0, 0, 1});
    }

    bool active_ = false;
    bool strict_ = false;
    bool changed_ = false;
    bool cleaned_ = false;
    bool lost_ = false;
};

Fields sta(std::string_view ssid) {
    return {.remaining_ms = 3000, .consent = 1, .ssid = buffer<pt_wfd_ssid>(ssid),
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
    require(adapter == adapterBytes, "RFC adapter byte order");
    return std::make_unique<FakePlatform>();
}
}

namespace {
void* openFixture() {
    void* handle = nullptr;
    require(pt_wfd_open_v3(abi, adapterBytes.data(), &handle) == Ok && handle, "open fake physical adapter");
    return handle;
}

struct Callbacks {
    unsigned checks = 0, found = 0, paired = 0, cancelAfter = 0;
    Status foundStatus = Ok, pairStatus = Ok;
    pt_wfd_pin pin = buffer<pt_wfd_pin>({'1', '2', '3', '4'});
    const std::thread::id owner = std::this_thread::get_id();

    pt_wfd_callbacks bind() {
        return {this, [](void* user) -> int32_t {
            auto& state = *static_cast<Callbacks*>(user);
            require(std::this_thread::get_id() == state.owner, "check is synchronous");
            return ++state.checks == state.cancelAfter ? Cancelled : Ok;
        }, [](void* user, const Fields* result) -> int32_t {
            auto& state = *static_cast<Callbacks*>(user);
            require(std::this_thread::get_id() == state.owner && text(result->aep) == "id",
                    "discovery reports the expected AEP on the calling thread");
            ++state.found;
            return state.foundStatus;
        }, [](void* user, const Fields* ceremony, pt_wfd_pin* pin) -> int32_t {
            auto& state = *static_cast<Callbacks*>(user);
            require(std::this_thread::get_id() == state.owner && ceremony->pair_kind == 3 &&
                    text(ceremony->aep) == "id", "pair invokes the expected ceremony on the calling thread");
            ++state.paired;
            if (state.pairStatus == Ok) *pin = state.pin;
            return state.pairStatus;
        }};
    }
};

void verifyStrictStaAbi() {
    auto* handle = openFixture();
    Fields out{};
    require(pt_wfd_recover_sta(handle, &out) == Ok && !out.sta_recovery_outcome, "no pending journal");
    require(pt_wfd_sta_check(handle, 0, &out) == Ok && out.sta_association == 1, "idle preflight");
    associated = true;
    require(pt_wfd_sta_check(handle, 0, &out) == Approval && out.error_domain == 7 &&
            out.error_value == StaDisruptionDenied, "associated station requires disruption consent");
    require(pt_wfd_sta_check(handle, 1, &out) == Ok && out.sta_association == 2, "authorized associated preflight");
    associated = false;

    Callbacks callbacks;
    const auto cb = callbacks.bind();
    auto strict = sta("DIRECT-fixture");
    strict.remote = buffer<pt_wfd_address>({192, 168, 49, 1});
    require(pt_wfd_join_sta(handle, &strict, &cb, &out) == Format, "strict STA requires an operating frequency");
    strict.frequency_mhz = 5745;
    auto ordinary = sta("s");
    ordinary.sta_allow_disruption = 1;
    require(pt_wfd_join_sta(handle, &ordinary, &cb, &out) == Format, "ordinary STA cannot authorize strict disruption");
    require(pt_wfd_join_sta(handle, &strict, &cb, &out) == Ok && out.sta_uplink_changed == 1 &&
            out.frequency_mhz == 5745 && out.luid == 801 && out.if_index == 15 &&
            std::ranges::all_of(out.guid, [](uint8_t value) { return value == 42; }) &&
            std::ranges::equal(bytes(out.local), std::array<uint8_t, 4>{192, 168, 49, 2}) &&
            std::ranges::equal(bytes(out.remote), bytes(strict.remote)), "strict STA returns interface and uplink evidence");
    drop = true;
    require(pt_wfd_refresh(handle, &out) == GroupLost && out.sta_uplink_changed == 1,
            "strict STA lease loss returns directly with station evidence");
    drop = false;
    const auto beforeRelease = releases;
    require(pt_wfd_release(handle, &out) == Ok && out.sta_uplink_changed == 1 &&
            out.sta_recovery_outcome == 2 && releases == beforeRelease + 1, "explicit release restores idle STA once");

    strict.ssid = buffer<pt_wfd_ssid>(std::string_view("DIRECT-fail"));
    const auto beforeFailure = releases;
    require(pt_wfd_join_sta(handle, &strict, &cb, &out) == Auth && out.error_domain == 3 &&
            out.error_value == finalWlanReason && out.sta_uplink_changed == 1 && !out.local.len &&
            releases == beforeFailure, "failed join preserves WLAN error and leaves cleanup to caller");
    require(pt_wfd_abort_sta(handle, &out) == Ok && out.sta_recovery_outcome == 2 &&
            releases == beforeFailure + 1, "explicit abort cleans up failed STA");

    strict.ssid = buffer<pt_wfd_ssid>(std::string_view("DIRECT-wait"));
    callbacks.cancelAfter = callbacks.checks + 4;
    require(pt_wfd_join_sta(handle, &strict, &cb, &out) == Cancelled &&
            callbacks.checks == callbacks.cancelAfter && !out.local.len, "cancellation interrupts pending STA");
    require(pt_wfd_abort_sta(handle, &out) == Ok, "abort cancelled STA");
    strict.ssid = buffer<pt_wfd_ssid>(std::string_view("DIRECT-fixture"));
    strict.sta_allow_disruption = 1;
    associated = true;
    require(pt_wfd_join_sta(handle, &strict, &cb, &out) == Ok && out.sta_uplink_changed == 2,
            "associated STA reports actual uplink disruption");
    require(pt_wfd_release(handle, &out) == Ok && out.sta_recovery_outcome == 1 &&
            out.sta_uplink_changed == 2, "associated STA reports restored uplink");
    associated = false;
    require(pt_wfd_close_v3(handle) == Ok, "close strict STA fixture");
}

void verifyInput(void* handle, const pt_wfd_callbacks& cb) {
    auto request = sta("s");
    Fields out{.modes = 99, .pass = buffer<pt_wfd_pass>(Bytes(8, 'x'))};
    require(pt_wfd_join_sta(handle, nullptr, &cb, &out) == Format && !out.modes && !out.pass.len &&
            out.pass.data[0] == 0, "null input clears previous output");
    require(pt_wfd_join_sta(handle, &request, &cb, nullptr) == Format, "null output is rejected");
    require(pt_wfd_join_sta(handle, &request, nullptr, &out) == Format, "operation needs a check callback");
    auto incomplete = cb;
    incomplete.check = nullptr;
    require(pt_wfd_join_sta(handle, &request, &incomplete, &out) == Format, "null check callback is rejected");
    const auto capacity = [&](auto member) {
        auto malformed = request;
        auto& field = malformed.*member;
        field.len = static_cast<uint32_t>(std::size(field.data) + 1);
        require(pt_wfd_join_sta(handle, &malformed, &cb, &out) == Format, "malformed fixed buffer length");
    };
    capacity(&Fields::ssid);
    capacity(&Fields::pass);
    capacity(&Fields::aep);
    capacity(&Fields::name);
    capacity(&Fields::pin);
    capacity(&Fields::local);
    capacity(&Fields::remote);
    request.pass.len = 7;
    require(pt_wfd_join_sta(handle, &request, &cb, &out) == Format, "short passphrase rejected");
    const Fields gc{.remaining_ms = 1000, .consent = 1, .aep = buffer<pt_wfd_aep>({0xed, 0xa0, 0x80})};
    require(pt_wfd_join_gc(handle, &gc, &cb, &out) == Format, "invalid UTF-8 AEP");
}

void verifyPairing(void* handle, Callbacks& callbacks, const pt_wfd_callbacks& cb) {
    Fields out{};
    Fields system{.frequency_mhz = 5745, .remaining_ms = 5000, .consent = 1, .system_pairing = 1,
        .ssid = buffer<pt_wfd_ssid>(std::string_view("DIRECT-AB")), .remote = buffer<pt_wfd_address>({192, 168, 49, 1})};
    require(pt_wfd_join_gc(handle, &system, &cb, &out) == Format, "direct join requires the selected AEP");
    system.aep = buffer<pt_wfd_aep>({'i', 'd'});
    require(pt_wfd_join_gc(handle, &system, &cb, &out) == Ok &&
            std::ranges::equal(bytes(out.remote), bytes(system.remote)), "system pairing retains the selected endpoint");
    require(pt_wfd_release(handle, &out) == Ok, "release system-paired client");
    system.pass = buffer<pt_wfd_pass>(Bytes(8, 'x'));
    require(pt_wfd_join_gc(handle, &system, &cb, &out) == Format, "stray credentials rejected");

    const Fields request{.remaining_ms = 3000, .consent = 1, .aep = buffer<pt_wfd_aep>({'i', 'd'})};
    for (auto response : {Ok, Denied, Timeout, Cancelled}) {
        callbacks.pairStatus = response;
        require(pt_wfd_join_gc(handle, &request, &cb, &out) == response &&
                (out.remote.len != 0) == (response == Ok), "return pairing callback outcome directly");
        require(pt_wfd_release(handle, &out) == Ok, "explicit GC cleanup");
    }
    callbacks.pairStatus = Ok;
    callbacks.pin.len = 2;
    require(pt_wfd_join_gc(handle, &request, &cb, &out) == Format, "short reply PIN rejected");
    require(pt_wfd_release(handle, &out) == Ok, "cleanup after malformed PIN");
    auto noPair = cb;
    noPair.pair = nullptr;
    require(pt_wfd_join_gc(handle, &request, &noPair, &out) == Denied &&
            callbacks.paired == 5, "only registered pair handler receives a ceremony");
    require(pt_wfd_release(handle, &out) == Ok, "cleanup after missing pair handler");
}

void verifyDirectOperations() {
    auto* handle = openFixture();
    Callbacks callbacks;
    const auto cb = callbacks.bind();
    Fields out{.modes = 99};
    require(wfd_c_read_capabilities(handle), "C consumer reads direct capabilities");
    int32_t foreign = Ok;
    std::thread([&] { foreign = pt_wfd_capabilities(handle, &out); }).join();
    require(foreign == Format && !out.modes, "foreign thread cannot use the caller-owned handle");
    verifyInput(handle, cb);

    const auto previousRecoveries = recoveries;
    Fields group{.remaining_ms = 3000};
    require(pt_wfd_start_ap(handle, &group, &cb, &out) == Approval, "group owner needs consent");
    group.consent = 1;
    require(pt_wfd_start_ap(handle, &group, &cb, &out) == Ok && out.frequency_mhz == 5745 &&
            text(out.ssid) == "s" && text(out.pass) == std::string(32, 't') &&
            legacyGroupFrequency(44) == 5220 && legacyGroupFrequency(0) == 0, "group owner returns credentials and channel");
    drop = true;
    require(pt_wfd_refresh(handle, &out) == GroupLost && !out.pass.len, "refresh reports loss without leaking credentials");
    drop = false;
    require(pt_wfd_release(handle, &out) == Ok && recoveries == previousRecoveries, "GO does not restore WLAN");
    require(pt_wfd_recover(handle, &out) == Ok && recoveries == previousRecoveries + 1, "explicit recovery");

    for (auto ssid : {"a", "f"}) {
        const auto request = sta(ssid);
        const bool rejected = std::string_view(ssid) == "f";
        require(pt_wfd_join_sta(handle, &request, &cb, &out) == (rejected ? Unreachable : Ok) &&
                (rejected ? out.error_domain == 3 && out.error_value == finalWlanReason : out.local.len == 4),
                "ordinary STA preserves final WLAN notification and reason");
        require(pt_wfd_release(handle, &out) == Ok, "explicit ordinary STA release");
    }

    const Fields scan{.remaining_ms = 1000};
    auto noDiscovery = cb;
    noDiscovery.found = nullptr;
    require(pt_wfd_scan(handle, &scan, &noDiscovery, &out) == Format, "scan needs a discovery callback");
    require(pt_wfd_scan(handle, &scan, &cb, &out) == Ok && callbacks.found == 1, "scan delivers discovery synchronously");
    callbacks.foundStatus = Cancelled;
    require(pt_wfd_scan(handle, &scan, &cb, &out) == Cancelled && callbacks.found == 2, "callback cancels discovery");
    verifyPairing(handle, callbacks, cb);
    const Fields wait{.remaining_ms = 1, .consent = 1, .aep = buffer<pt_wfd_aep>(std::string_view("wait"))};
    require(pt_wfd_join_gc(handle, &wait, &cb, &out) == Timeout, "deadline interrupts waiting GC");
    require(pt_wfd_release(handle, &out) == Ok, "cleanup timed-out GC");

    for (const std::string_view aep : {"scope0", "scope1", "bare0", "bare1", "conflict0", "conflict1",
                                       "pair0", "lookup1", "mismatch1", "missing1"}) {
        const bool scoped = aep.starts_with("scope");
        const bool missing = aep.starts_with("lookup") || aep.starts_with("missing");
        const Fields request{.remaining_ms = 3000, .consent = 1, .aep = buffer<pt_wfd_aep>(aep)};
        require(pt_wfd_join_gc(handle, &request, &cb, &out) == (scoped ? Ok : missing ? Interface : Endpoint),
                "GC distinguishes lookup failure from scope conflict");
        require(scoped ? out.if_index == 9 && out.luid == 22 && out.guid[0] == 42 &&
                          out.local.len == 16 && out.local.data[15] == 1 &&
                          out.remote.len == 16 && out.remote.data[15] == 2 : !out.local.len,
                "only an unambiguous scoped endpoint is returned");
        require(pt_wfd_release(handle, &out) == Ok, "release GC fixture");
    }
    const auto beforeClose = releases;
    require(pt_wfd_close_v3(handle) == Ok && releases == beforeClose, "close after explicit release does not repeat cleanup");
    auto* live = openFixture();
    require(pt_wfd_start_ap(live, &group, &cb, &out) == Ok && pt_wfd_close_v3(live) == Ok &&
            releases == beforeClose + 1, "close consumes a live handle and cleans up its owned group once");
}
}

int main(int argc, char** argv) {
    if (argc == 2 && std::string_view(argv[1]) == "--strict-sta") {
        verifyStrictStaPolicy();
        verifyStrictStaAbi();
        return 0;
    }
    verifyGcDualStack();
    verifyRecovery();
    verifyApReferences();
    verifyStaTransitions();
    verifyPairDeferrals();
    verifyDirectOperations();
    std::cout << "C/C++ direct Wi-Fi Direct ABI and fake native operations PASS\n";
}
