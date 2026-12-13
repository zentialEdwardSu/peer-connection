#include "notelink_windows.h"
#include "ble_advertising.hpp"
#include "ble_central.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <wincrypt.h>
#include <wlanapi.h>
#include <iphlpapi.h>
#include <winrt/Windows.Devices.Bluetooth.h>
#include <winrt/Windows.Devices.Bluetooth.GenericAttributeProfile.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Storage.Streams.h>
#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <exception>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

using namespace winrt;
using namespace Windows::Devices::Bluetooth;
using namespace Windows::Devices::Bluetooth::GenericAttributeProfile;
using namespace Windows::Storage::Streams;

namespace {
const guid kServiceUuid{L"b6e4f100-77b7-4d35-9f52-3b4be45c3010"};
const guid kControlUuid{L"b6e4f110-77b7-4d35-9f52-3b4be45c3010"};

struct Subscriber {
    GattSubscribedClient client{nullptr};
    GattSession session{nullptr};
    GattLocalCharacteristic control{nullptr};
    hstring device_id;
    uint64_t link = 0;
    bool retired = false;
    bool session_closed = false;
    event_token write_token{};
    event_token mtu_token{};
    event_token status_token{};
    bool write_registered = false;
    bool mtu_registered = false;
    bool status_registered = false;
};

std::recursive_mutex g_ble_lifecycle;
// An unresolved WinRT operation stays owned until stop can join it. The
// module is pinned before starting a generation.
nl_ble::central* g_central = nullptr;
std::timed_mutex g_cccd_callbacks;
std::mutex g_mutex;
std::condition_variable g_events_changed;
std::mutex g_write_order;
std::condition_variable g_write_changed;
uint64_t g_write_next = 0;
uint64_t g_write_serving = 0;
constexpr uint64_t kMaxPendingWrites = 4;
constexpr auto kBleDrainTimeout = std::chrono::milliseconds(2250);
nl_ble::inbox g_inbox;
nl_ble::inbox g_discovery_scan_inbox;
nl_ble::advertising_state g_advertising;
uint64_t g_generation = 0;
uint64_t g_discovery_scan_generation = 0;
uint64_t g_discovery_adv_generation = 0;
bool g_discovery_adv_stop_failed = false;
uint64_t g_link = 0;
Subscriber g_subscriber;
std::string g_last_error;

GattServiceProvider g_service_provider{nullptr};
GattLocalCharacteristic g_control{nullptr};
event_token g_subscribed_token{};
event_token g_status_token{};

struct WriteSlot {
    ~WriteSlot() {
        {
            std::lock_guard lock(g_write_order);
            ++g_write_serving;
        }
        g_write_changed.notify_all();
    }
};

bool drain_ble_writes(std::chrono::steady_clock::time_point deadline) {
    std::unique_lock order(g_write_order);
    return g_write_changed.wait_until(order, deadline, [] { return g_write_next == g_write_serving; });
}

std::vector<uint8_t> mtu_payload(uint16_t mtu) {
    return {static_cast<uint8_t>(mtu & 0xff), static_cast<uint8_t>(mtu >> 8)};
}

void trace(std::string const& message) noexcept {
    auto line = std::string("[Peer Transport native] ") + message + "\n";
    std::fwrite(line.data(), 1, line.size(), stderr);
    std::fflush(stderr);
    OutputDebugStringA(line.c_str());
}

struct ApartmentLifetime {
    bool owns_initialization = false;

    ApartmentLifetime() {
        auto result = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        if (result == RPC_E_CHANGED_MODE) {
            // GUI and scripting hosts may have initialized this thread as STA.
            // WinRT is already available; changing the apartment is neither
            // necessary nor legal.
            trace("using existing COM apartment");
            return;
        }
        check_hresult(result);
        owns_initialization = true;
    }

    ~ApartmentLifetime() {
        if (owns_initialization) CoUninitialize();
    }
};

void ensure_apartment() {
    thread_local ApartmentLifetime apartment;
    static_cast<void>(apartment);
}

std::string narrow(hstring const& value) {
    if (value.empty()) return {};
    int length = WideCharToMultiByte(CP_UTF8, 0, value.c_str(), -1, nullptr, 0, nullptr, nullptr);
    if (length <= 0) throw std::runtime_error("Invalid UTF-16 input");
    std::string result(static_cast<size_t>(length), '\0');
    if (WideCharToMultiByte(CP_UTF8, 0, value.c_str(), -1, result.data(), length, nullptr, nullptr) <= 0) {
        throw std::runtime_error("Unable to convert UTF-16 input");
    }
    result.pop_back();
    return result;
}

IBuffer buffer_from(std::vector<uint8_t> const& value) {
    DataWriter writer;
    writer.WriteBytes(value);
    return writer.DetachBuffer();
}

std::vector<uint8_t> bytes_from(IBuffer const& buffer) {
    DataReader reader = DataReader::FromBuffer(buffer);
    std::vector<uint8_t> result(reader.UnconsumedBufferLength());
    if (!result.empty()) reader.ReadBytes(result);
    return result;
}

bool enqueue(uint64_t generation, nl_ble::event event) {
    auto queued = g_inbox.push(generation, std::move(event));
    g_events_changed.notify_all();
    return queued;
}

void fail_ble(uint64_t generation, int kind, uint64_t link = 0) {
    std::lock_guard lock(g_mutex);
    if (link != 0 && (g_subscriber.link != link || g_subscriber.retired)) return;
    g_inbox.fail(generation, kind, link);
    g_events_changed.notify_all();
}

template <typename Operation>
auto await_ble(Operation const& operation) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (operation.Status() == Windows::Foundation::AsyncStatus::Started) {
        if (std::chrono::steady_clock::now() >= deadline) {
            operation.Cancel();
            throw std::runtime_error("Windows BLE operation timed out");
        }
        Sleep(5);
    }
    return operation.GetResults();
}

void receive_write(uint64_t generation, uint64_t link, GattWriteRequestedEventArgs const& args) {
    try {
        const auto session = args.Session();
        const auto device = session.DeviceId().Id();
        {
            std::lock_guard lock(g_mutex);
            if (!g_inbox.current(generation) || g_subscriber.link != link || g_subscriber.retired) return;
            if (g_subscriber.device_id != device) return;
        }
        auto deferral = args.GetDeferral();
        // Keep the ticket until the deferral is completed, including the error path.
        std::optional<WriteSlot> release_slot;
        try {
            std::unique_lock order(g_write_order);
            bool generation_current;
            {
                std::lock_guard lock(g_mutex);
                generation_current = g_inbox.current(generation) && g_subscriber.link == link && !g_subscriber.retired;
            }
            if (!generation_current) {
                order.unlock();
                deferral.Complete();
                return;
            }
            if (g_write_next - g_write_serving == kMaxPendingWrites) {
                order.unlock();
                fail_ble(generation, nl_ble::overflow, link);
                deferral.Complete();
                return;
            }
            const auto ticket = g_write_next++;
            g_write_changed.wait(order, [ticket] { return g_write_serving == ticket; });
            order.unlock();
            release_slot.emplace();
            bool current;
            {
                std::lock_guard lock(g_mutex);
                current = g_inbox.current(generation) && g_subscriber.link == link && !g_subscriber.retired;
            }
            auto request = current ? await_ble(args.GetRequestAsync()) : nullptr;
            if (request) {
                auto value = request.Value();
                bool accepted = false;
                const auto mtu = session.MaxPduSize();
                if (value.Length() > 0 && value.Length() <= nl_ble::max_value &&
                        mtu >= 23 && value.Length() <= static_cast<uint32_t>(mtu - 3)) {
                    auto bytes = bytes_from(value);
                    const auto still_active = session.SessionStatus() == GattSessionStatus::Active;
                    std::lock_guard lock(g_mutex);
                    if (still_active && g_inbox.current(generation) && g_subscriber.link == link &&
                            !g_subscriber.retired) {
                        accepted = enqueue(generation, {nl_ble::record, link, std::move(bytes)});
                    }
                } else {
                    fail_ble(generation, nl_ble::failed, link);
                }
                if (request.Option() == GattWriteOption::WriteWithResponse) {
                    if (accepted) request.Respond();
                    else request.RespondWithProtocolError(0x03); // Write Not Permitted
                }
            }
            deferral.Complete();
        } catch (...) {
            try { deferral.Complete(); } catch (...) {}
            fail_ble(generation, nl_ble::failed, link);
        }
    } catch (...) {
        fail_ble(generation, nl_ble::failed, link);
    }
}

std::string bluetooth_error(std::optional<int> error) {
    return "BluetoothError=" + (error ? std::to_string(*error) : "unavailable");
}

void fail_advertising(uint64_t generation, bool live_aborted, std::string const& message) {
    std::lock_guard lock(g_mutex);
    if (!g_advertising.confirm_abort(generation, live_aborted) || !g_inbox.current(generation)) return;
    g_last_error = message;
    g_inbox.fail(generation, nl_ble::failed);
    g_events_changed.notify_all();
}

void advertisement_status_changed(uint64_t generation, GattServiceProvider const& provider,
        GattServiceProviderAdvertisementStatusChangedEventArgs const& args) {
    if (args.Status() != GattServiceProviderAdvertisementStatus::Aborted) return;
    std::optional<int> error;
    try { error = static_cast<int>(args.Error()); } catch (...) {}
    bool was_ready;
    {
        std::lock_guard lock(g_mutex);
        if (!g_advertising.current(generation)) return;
        was_ready = g_advertising.observe_abort(generation, error);
    }
    const auto message = "Windows GATT advertising reported Aborted, " + bluetooth_error(error);
    trace(message);
    // A startup notification can be dispatched after readiness. Re-read the
    // provider outside the mutex before treating that report as terminal.
    if (was_ready) {
        try {
            const auto live_aborted = provider.AdvertisementStatus() == GattServiceProviderAdvertisementStatus::Aborted;
            fail_advertising(generation, live_aborted, message);
        } catch (...) {
            const auto failure = message + ", unable to verify live status";
            trace(failure);
            fail_advertising(generation, true, failure);
        }
    }
}

int start_advertising(uint64_t generation, GattServiceProvider const& provider, const uint8_t* hint, int32_t length) {
    using nl_ble::advertisement_start;
    using nl_ble::advertisement_status;
    using state = nl_ble::advertising_state;
    const bool requested_hint = length > 0;
    GattServiceProviderAdvertisingParameters parameters;
    parameters.IsConnectable(true);
    parameters.IsDiscoverable(true);
    bool configured_hint = false;
    if (requested_hint) {
        try {
            parameters.ServiceData(buffer_from({hint, hint + length}));
            configured_hint = true;
        } catch (...) {
            trace("GATT service data unavailable");
        }
    }
    const auto deadline = state::clock::now() + state::timeout;
    provider.StartAdvertising(parameters);
    for (;;) {
        uint64_t revision;
        {
            std::lock_guard lock(g_mutex);
            revision = g_advertising.abort_revision;
        }
        auto raw_status = provider.AdvertisementStatus();
        if (raw_status == GattServiceProviderAdvertisementStatus::Started ||
                raw_status == GattServiceProviderAdvertisementStatus::StartedWithoutAllAdvertisementData) {
            // Confirm live readiness and commit it only if no abort callback
            // crossed the sample. Later callbacks validate the live status.
            raw_status = provider.AdvertisementStatus();
        }
        auto status = advertisement_status::pending;
        if (raw_status == GattServiceProviderAdvertisementStatus::Started) status = advertisement_status::full;
        if (raw_status == GattServiceProviderAdvertisementStatus::StartedWithoutAllAdvertisementData) {
            status = advertisement_status::partial;
        }
        {
            std::lock_guard lock(g_mutex);
            if (!g_inbox.current(generation)) {
                throw std::runtime_error("Windows GATT provider failed during start, " +
                    bluetooth_error(g_advertising.abort_error));
            }
            switch (g_advertising.observe_start(generation, revision, status, requested_hint, configured_hint,
                    state::clock::now(), deadline)) {
            case advertisement_start::full:
                return nl_ble::started;
            case advertisement_start::without_hint:
                return nl_ble::without_hint;
            case advertisement_start::missing_uuid:
                throw std::runtime_error("Windows omitted data from UUID-only GATT advertising, " +
                    bluetooth_error(g_advertising.abort_error));
            case advertisement_start::timed_out:
                throw std::runtime_error("Windows GATT advertising did not become ready, AdvertisementStatus=" +
                    std::to_string(static_cast<int>(raw_status)) + ", " + bluetooth_error(g_advertising.abort_error));
            case advertisement_start::cancelled:
                throw std::runtime_error("Windows GATT advertising startup was superseded");
            case advertisement_start::pending:
                break;
            }
        }
        std::this_thread::sleep_until(std::min(deadline, state::clock::now() + state::poll_interval));
    }
}

void retire(Subscriber& subscriber, bool close = false) noexcept {
    try { if (subscriber.write_registered) subscriber.control.WriteRequested(subscriber.write_token); } catch (...) {}
    try { if (subscriber.mtu_registered) subscriber.session.MaxPduSizeChanged(subscriber.mtu_token); } catch (...) {}
    try { if (subscriber.status_registered) subscriber.session.SessionStatusChanged(subscriber.status_token); } catch (...) {}
    try { if (close && subscriber.session) subscriber.session.Close(); } catch (...) {}
}

// Windows may invoke an already-dispatched callback after event removal.
// Pin the module once BLE is used so those callbacks can check their scope
// safely even if the caller releases its library handle.
void pin_ble_module() {
    HMODULE module{};
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
            reinterpret_cast<LPCWSTR>(&nl_ble_start_v2), &module)) {
        throw std::runtime_error("Cannot retain Windows BLE bridge callbacks");
    }
}

void set_error(std::string value) {
    std::lock_guard lock(g_mutex);
    g_last_error = std::move(value);
}

template <typename Function>
int guarded(Function&& function, bool clear_error_on_success = true) noexcept {
    try {
        function();
        if (clear_error_on_success) set_error({});
        return 0;
    } catch (hresult_error const& error) {
        set_error(narrow(error.message()));
    } catch (std::exception const& error) {
        set_error(error.what());
    } catch (...) {
        set_error("Unknown Windows native error");
    }
    return -1;
}

GattLocalCharacteristic create_characteristic(
    GattServiceProvider const& provider,
    guid const& uuid,
    GattCharacteristicProperties properties,
    GattProtectionLevel read_level,
    GattProtectionLevel write_level
) {
    GattLocalCharacteristicParameters parameters;
    parameters.CharacteristicProperties(properties);
    // Windows validates protection settings against the characteristic's
    // operations. Setting a write level on a read-only characteristic (or
    // read/write levels on a notify-only characteristic) returns E_INVALIDARG.
    const auto raw_properties = static_cast<uint32_t>(properties);
    const auto read_bit = static_cast<uint32_t>(GattCharacteristicProperties::Read);
    const auto write_bits = static_cast<uint32_t>(
        GattCharacteristicProperties::Write | GattCharacteristicProperties::WriteWithoutResponse
    );
    if ((raw_properties & read_bit) != 0) parameters.ReadProtectionLevel(read_level);
    if ((raw_properties & write_bits) != 0) parameters.WriteProtectionLevel(write_level);
    auto result = await_ble(provider.Service().CreateCharacteristicAsync(uuid, parameters));
    const auto error = result.Error();
    if (error != BluetoothError::Success) {
        throw std::runtime_error("Unable to create BLE characteristic, " + bluetooth_error(static_cast<int>(error)));
    }
    return result.Characteristic();
}

int copy_blob(DATA_BLOB const& blob, uint8_t* output, int capacity) {
    if (output == nullptr || capacity < static_cast<int>(blob.cbData)) {
        return blob.cbData == 0 ? 0 : -static_cast<int>(blob.cbData);
    }
    std::memcpy(output, blob.pbData, blob.cbData);
    return static_cast<int>(blob.cbData);
}
}

int32_t nl_initialize() {
    return guarded([] {
        ensure_apartment();
        trace("initialized");
    });
}

int32_t nl_capabilities() {
    int result = NL_CAP_DPAPI;
    if (nl_ble_supported_v2() == 1) result |= NL_CAP_BLE_PERIPHERAL;
    if (nl_ble_central_supported_v4() == 1) result |= NL_CAP_BLE_CENTRAL;
    char address[64]{};
    uint8_t ssid[DOT11_SSID_MAX_LENGTH]{};
    if (nl_lan_info(address, static_cast<int32_t>(sizeof(address)), ssid, static_cast<int32_t>(sizeof(ssid))) >= 0) {
        result |= NL_CAP_LAN;
    }
    return result;
}

int32_t nl_ble_supported_v2() {
    try {
        ensure_apartment();
        auto adapter = await_ble(BluetoothAdapter::GetDefaultAsync());
        return adapter && adapter.IsPeripheralRoleSupported() ? 1 : 0;
    } catch (...) {
        return 0;
    }
}

int32_t nl_ble_central_supported_v4() {
    try {
        ensure_apartment();
        const auto adapter = await_ble(BluetoothAdapter::GetDefaultAsync());
        return adapter && adapter.IsCentralRoleSupported() ? 1 : 0;
    } catch (...) {
        return 0;
    }
}

int32_t nl_ble_discovery_supported_v5() {
    try {
        ensure_apartment();
        const auto adapter = await_ble(BluetoothAdapter::GetDefaultAsync());
        return adapter && adapter.IsCentralRoleSupported() && adapter.IsPeripheralRoleSupported() ? 1 : 0;
    } catch (...) {
        return 0;
    }
}

static void stop_central(bool discovery) {
    if (!g_central) return;
    {
        std::lock_guard lock(g_mutex);
        if (discovery) {
            g_discovery_scan_inbox.start(0);
        } else {
            ++g_generation;
            g_inbox.start(0);
        }
    }
    g_events_changed.notify_all();
    if (!g_central->stop()) throw std::runtime_error("Windows BLE Central stop not confirmed");
    delete std::exchange(g_central, nullptr);
    if (discovery) {
        std::lock_guard lock(g_mutex);
        g_discovery_scan_generation = 0;
        g_events_changed.notify_all();
    }
}

static int32_t start_scan(uint64_t discovery_generation) {
    std::lock_guard lifecycle(g_ble_lifecycle);
    return guarded([&] {
        const bool discovery = discovery_generation != 0;
        const auto inbound_live = [&] {
            if (!discovery || !g_discovery_adv_generation) return false;
            std::lock_guard lock(g_mutex);
            return g_subscriber.client && !g_subscriber.retired;
        };
        if (g_central || g_discovery_adv_stop_failed || (discovery
                ? ((g_service_provider && !g_discovery_adv_generation) ||
                   g_discovery_adv_generation == discovery_generation || inbound_live())
                : (g_service_provider || g_discovery_adv_generation))) {
            throw std::runtime_error("Windows BLE role already active");
        }
        if (nl_ble_central_supported_v4() != 1) throw std::runtime_error("Windows BLE Central unavailable");
        pin_ble_module();
        auto& inbox = discovery ? g_discovery_scan_inbox : g_inbox;
        uint64_t generation = discovery_generation;
        {
            std::lock_guard lock(g_mutex);
            if (discovery) g_discovery_scan_generation = generation;
            else generation = ++g_generation;
            inbox.start(generation);
        }
        g_events_changed.notify_all();
        try {
            g_central = new nl_ble::central([generation, &inbox](nl_ble::event event) {
                std::lock_guard lock(g_mutex);
                if (event.kind == nl_ble::failed) inbox.fail(generation, event.kind, event.link);
                const bool queued = event.kind != nl_ble::failed && inbox.push(generation, std::move(event));
                g_events_changed.notify_all();
                return queued;
            }, discovery);
        } catch (...) {
            std::lock_guard lock(g_mutex);
            inbox.start(0);
            if (discovery) g_discovery_scan_generation = 0;
            g_events_changed.notify_all();
            throw;
        }
        if (!g_central->started()) {
            try { stop_central(discovery); }
            catch (...) {
                throw std::runtime_error("Windows BLE scan failed and stop was not confirmed");
            }
            throw std::runtime_error("Windows BLE scan failed");
        }
    });
}

int32_t nl_ble_scan_start_v4() { return start_scan(0); }

int32_t nl_ble_connect_v4(uint64_t candidate) {
    std::lock_guard lifecycle(g_ble_lifecycle);
    return guarded([&] {
        if (g_discovery_scan_generation || !g_central || !g_central->connect(candidate))
            throw std::runtime_error("Windows BLE candidate unavailable");
    });
}

int32_t nl_ble_write_v4(uint64_t link, const uint8_t* value, int32_t length) {
    std::lock_guard lifecycle(g_ble_lifecycle);
    return guarded([&] {
        if (g_discovery_scan_generation || !g_central || !g_central->write(link, value, length))
            throw std::runtime_error("Windows BLE write failed");
    });
}

int32_t nl_ble_central_stop_confirmed_v4() {
    std::lock_guard lifecycle(g_ble_lifecycle);
    return guarded([] {
        if (g_discovery_scan_generation) throw std::runtime_error("Windows BLE discovery scan is active");
        stop_central(false);
    });
}

static void stop_ble(bool confirm, bool discovery = false);

static void stop_discovery_advertising() {
    if (g_discovery_adv_stop_failed) throw std::runtime_error("Windows BLE discovery advertiser stop was not confirmed");
    try { stop_ble(true, true); }
    catch (...) {
        g_discovery_adv_stop_failed = true;
        throw;
    }
    std::lock_guard lock(g_mutex);
    g_discovery_adv_generation = 0;
    g_events_changed.notify_all();
}

static int32_t start_ble(const uint8_t* hint, int32_t length, uint64_t discovery_generation) {
    std::lock_guard lifecycle(g_ble_lifecycle);
    int result = nl_ble::start_failed;
    const auto status = guarded([&] {
        ensure_apartment();
        const bool discovery = discovery_generation != 0;
        if (g_discovery_adv_generation || (g_central && (!discovery || !g_discovery_scan_generation)) ||
                (discovery && (g_service_provider || g_discovery_scan_generation == discovery_generation ||
                    (g_central && g_central->has_selection())))) {
            throw std::runtime_error("Windows BLE role already active");
        }
        if (length < 0 || length > nl_ble::max_hint || (length > 0 && !hint)) {
            throw std::invalid_argument("Invalid BLE service data");
        }
        auto uuid = kServiceUuid;
        if (discovery) {
            const auto decoded = nl_ble::decode_discovery_hint({hint, static_cast<size_t>(length)});
            if (!decoded) throw std::invalid_argument("Invalid BLE discovery hint");
            uuid = nl_ble::discovery_uuid(*decoded);
        } else {
            nl_ble_stop_v2();
        }
        set_error({});
        if (!drain_ble_writes(std::chrono::steady_clock::now() + kBleDrainTimeout)) {
            throw std::runtime_error("Previous Windows BLE writes did not drain");
        }
        {
            std::unique_lock callbacks(g_cccd_callbacks, std::defer_lock);
            if (!callbacks.try_lock_for(kBleDrainTimeout)) {
                throw std::runtime_error("Previous Windows BLE CCCD callbacks did not drain");
            }
        }
        pin_ble_module();
        auto created = await_ble(GattServiceProvider::CreateAsync(uuid));
        const auto error = created.Error();
        if (error != BluetoothError::Success) {
            throw std::runtime_error("Unable to create GATT service, " + bluetooth_error(static_cast<int>(error)));
        }
        auto provider = created.ServiceProvider();
        auto control = create_characteristic(
            provider, kControlUuid,
            GattCharacteristicProperties::Write | GattCharacteristicProperties::WriteWithoutResponse |
                GattCharacteristicProperties::Notify,
            GattProtectionLevel::Plain, GattProtectionLevel::Plain
        );
        uint64_t generation = 0;
        {
            std::lock_guard lock(g_mutex);
            generation = ++g_generation;
            g_discovery_adv_generation = discovery_generation;
            g_advertising = {};
            g_advertising.generation = generation;
            g_inbox.start(generation);
            g_service_provider = provider;
            g_control = control;
        }

        const auto cleanup = [discovery] {
            if (!discovery) {
                nl_ble_stop_v2();
                return;
            }
            try { stop_discovery_advertising(); }
            catch (...) { trace("Windows BLE discovery advertising startup cleanup was not confirmed"); }
        };

        try {
            g_subscribed_token = control.SubscribedClientsChanged(
                [generation](GattLocalCharacteristic const& sender, auto const&) {
                    // Serialize snapshots so an older CCCD observation cannot
                    // overwrite a later one when WinRT dispatches concurrently.
                    std::lock_guard callback(g_cccd_callbacks);
                    Subscriber previous;
                    Subscriber fresh;
                    try {
                        hstring subscribed_device;
                        GattSession subscribed_session{nullptr};
                        bool retired;
                        bool session_closed;
                        {
                            std::lock_guard lock(g_mutex);
                            if (!g_inbox.current(generation)) return;
                            subscribed_device = g_subscriber.device_id;
                            subscribed_session = g_subscriber.session;
                            retired = g_subscriber.retired;
                            session_closed = g_subscriber.session_closed;
                        }
                        auto clients = sender.SubscribedClients();
                        bool retired_present = false;
                        for (auto const& client : clients) {
                            auto session = client.Session();
                            auto device = session.DeviceId().Id();
                            if (subscribed_device == device && !retired &&
                                    subscribed_session.SessionStatus() == GattSessionStatus::Active) return;
                            if (subscribed_device == device && subscribed_session == session && retired && !session_closed) {
                                retired_present = true;
                                continue;
                            }
                            if (session.SessionStatus() != GattSessionStatus::Active) continue;
                            if (!fresh.client) {
                                fresh.client = client;
                                fresh.session = std::move(session);
                                fresh.device_id = std::move(device);
                            }
                        }
                        if (retired_present && !fresh.client) return;
                        {
                            std::lock_guard lock(g_mutex);
                            if (!g_inbox.current(generation)) return;
                            if (g_subscriber.client) {
                                if (!g_subscriber.retired) enqueue(generation, {nl_ble::closed, g_subscriber.link, {}});
                                previous = std::exchange(g_subscriber, {});
                            }
                            if (fresh.client) fresh.link = ++g_link;
                        }
                        retire(previous);
                        if (!fresh.client) return;
                        const auto link = fresh.link;
                        fresh.mtu_token = fresh.session.MaxPduSizeChanged(
                            [generation, link](GattSession const& session, auto const&) {
                                try {
                                    const auto mtu = session.MaxPduSize();
                                    std::lock_guard lock(g_mutex);
                                    if (g_inbox.current(generation) && link == g_subscriber.link && !g_subscriber.retired) {
                                        enqueue(generation, {nl_ble::mtu, link, mtu_payload(mtu)});
                                    }
                                } catch (...) { fail_ble(generation, nl_ble::failed, link); }
                            });
                        fresh.mtu_registered = true;
                        fresh.status_token = fresh.session.SessionStatusChanged(
                            [generation, link](auto const&, GattSessionStatusChangedEventArgs const& args) {
                                try {
                                    if (args.Status() != GattSessionStatus::Closed) return;
                                    std::lock_guard lock(g_mutex);
                                    if (g_inbox.current(generation) && link == g_subscriber.link) {
                                        g_subscriber.session_closed = true;
                                        if (!g_subscriber.retired) {
                                            g_subscriber.retired = true;
                                            enqueue(generation, {nl_ble::closed, link, {}});
                                        }
                                    }
                                } catch (...) { fail_ble(generation, nl_ble::failed, link); }
                            });
                        fresh.status_registered = true;
                        // When a subscription is retired WinRT may still dispatch its
                        // old handler. Each installed handler retains that link only.
                        fresh.control = sender;
                        fresh.write_token = sender.WriteRequested(
                            [generation, link](auto const&, GattWriteRequestedEventArgs const& args) {
                                receive_write(generation, link, args);
                            });
                        fresh.write_registered = true;
                        {
                            std::lock_guard lock(g_mutex);
                            if (g_inbox.current(generation) && fresh.session.SessionStatus() == GattSessionStatus::Active) {
                                const auto mtu = fresh.session.MaxPduSize();
                                if (enqueue(generation, {nl_ble::ready, link, mtu_payload(mtu)})) {
                                    g_subscriber = std::exchange(fresh, {});
                                }
                            }
                        }
                        retire(fresh);
                    } catch (...) {
                        retire(fresh);
                        fail_ble(generation, nl_ble::failed);
                    }
                });
            g_status_token = provider.AdvertisementStatusChanged(
                [generation](GattServiceProvider const& sender, GattServiceProviderAdvertisementStatusChangedEventArgs const& args) {
                    try { advertisement_status_changed(generation, sender, args); }
                    catch (...) {
                        const auto message = "Unable to read Windows GATT advertisement status, BluetoothError=unavailable";
                        trace(message);
                        fail_advertising(generation, true, message);
                    }
                });
            // The discovery UUID is the complete D1 advertisement. Service Data remains legacy-only.
            result = start_advertising(generation, provider, discovery ? nullptr : hint, discovery ? 0 : length);
            {
                std::lock_guard lock(g_mutex);
                if (!g_inbox.current(generation)) {
                    throw std::runtime_error("Windows GATT provider failed during start, " +
                        bluetooth_error(g_advertising.abort_error));
                }
            }
        } catch (hresult_error const& error) {
            const auto context = [&] {
                std::lock_guard lock(g_mutex);
                return bluetooth_error(g_advertising.abort_error);
            }();
            cleanup();
            throw std::runtime_error("Windows GATT advertising startup failed: " + narrow(error.message()) + ", " + context);
        } catch (...) {
            cleanup();
            throw;
        }
    }, false);
    return status == 0 ? result : nl_ble::start_failed;
}

int32_t nl_ble_start_v2(const uint8_t* hint, int32_t length) { return start_ble(hint, length, 0); }

static int32_t poll_from(nl_ble::inbox& inbox, int32_t* type, uint64_t* link, uint8_t* payload, int32_t* length) {
    const auto event = inbox.front();
    if (!event) return 0;
    *type = event->kind;
    *link = event->link;
    *length = static_cast<int32_t>(event->payload.size());
    if (*length > 0) std::memcpy(payload, event->payload.data(), *length);
    inbox.pop();
    return 1;
}

int32_t nl_ble_poll_v2(int32_t* type, uint64_t* link, uint8_t* payload, int32_t capacity,
        int32_t* length, int32_t timeout_ms) {
    if (!type || !link || !payload || capacity < nl_ble::max_value || !length) return -1;
    std::unique_lock lock(g_mutex);
    if (g_discovery_scan_generation || g_discovery_adv_generation) return 0;
    const auto generation = g_generation;
    g_events_changed.wait_for(lock, std::chrono::milliseconds(std::clamp(timeout_ms, 0, 1000)),
        [generation] { return g_inbox.front() || generation != g_generation; });
    if (generation != g_generation || g_discovery_scan_generation || g_discovery_adv_generation) return 0;
    return poll_from(g_inbox, type, link, payload, length);
}

static void notify_ble(uint64_t link, const uint8_t* value, int32_t length) {
    ensure_apartment();
    if (length <= 0 || length > nl_ble::max_value || !value) throw std::invalid_argument("Invalid GATT value size");
    GattLocalCharacteristic control{nullptr};
    GattSubscribedClient target{nullptr};
    GattSession session{nullptr};
    {
        std::lock_guard lock(g_mutex);
        if (!g_inbox.current(g_generation) || link == 0 || g_subscriber.link != link || g_subscriber.retired) {
            throw std::runtime_error("BLE link is closed");
        }
        control = g_control;
        target = g_subscriber.client;
        session = g_subscriber.session;
    }
    if (length > session.MaxPduSize() - 3) throw std::runtime_error("GATT value exceeds the negotiated ATT MTU");
    auto result = await_ble(control.NotifyValueAsync(buffer_from({value, value + length}), target));
    if (result.Status() != GattCommunicationStatus::Success) {
        throw std::runtime_error("BLE notification failed status=" +
            std::to_string(static_cast<int32_t>(result.Status())));
    }
    std::lock_guard lock(g_mutex);
    if (!g_inbox.current(g_generation) || g_subscriber.link != link || g_subscriber.retired) {
        throw std::runtime_error("BLE link closed during notification");
    }
}

int32_t nl_ble_notify_v2(uint64_t link, const uint8_t* value, int32_t length) {
    std::lock_guard lifecycle(g_ble_lifecycle);
    return guarded([&] {
        if (g_discovery_adv_generation) throw std::runtime_error("Windows BLE discovery advertiser is active");
        notify_ble(link, value, length);
    });
}

static void disconnect_ble(uint64_t link) {
    ensure_apartment();
    GattSession session{nullptr};
    {
        std::lock_guard lock(g_mutex);
        if (!g_inbox.current(g_generation) || link == 0 || g_subscriber.link != link || g_subscriber.retired) {
            throw std::runtime_error("BLE link is closed");
        }
        g_subscriber.retired = true;
        enqueue(g_generation, {nl_ble::closed, link, {}});
        session = g_subscriber.session;
    }
    session.Close();
}

int32_t nl_ble_disconnect_v2(uint64_t link) {
    std::lock_guard lifecycle(g_ble_lifecycle);
    return guarded([&] {
        if (g_discovery_scan_generation || g_discovery_adv_generation)
            throw std::runtime_error("Windows BLE discovery is active");
        if (g_central) {
            if (!g_central->disconnect(link)) throw std::runtime_error("Windows BLE link is closed");
            return;
        }
        disconnect_ble(link);
    });
}

static void stop_ble(bool confirm, bool discovery) {
    std::lock_guard lifecycle(g_ble_lifecycle);
    if (!discovery && (g_central || g_discovery_adv_generation)) {
        if (confirm) throw std::runtime_error("Conflicting Windows BLE role is active");
        return;
    }
    try { ensure_apartment(); } catch (...) {}
    GattServiceProvider provider{nullptr};
    GattLocalCharacteristic control{nullptr};
    Subscriber subscriber;
    {
        std::lock_guard lock(g_mutex);
        ++g_generation;
        g_advertising = {};
        g_inbox.start(0);
        provider = std::exchange(g_service_provider, nullptr);
        control = std::exchange(g_control, nullptr);
        subscriber = std::exchange(g_subscriber, {});
    }
    g_events_changed.notify_all();

    std::exception_ptr stop_error;
    bool writes_drained = true;
    bool callbacks_drained = true;
    if (confirm) {
        if (provider) {
            using status = GattServiceProviderAdvertisementStatus;
            bool stop_required = true;
            try {
                const auto current = provider.AdvertisementStatus();
                stop_required = current != status::Stopped && current != status::Aborted && current != status::Created;
            } catch (...) {
                // If the status cannot be read, still ask WinRT to stop.
            }
            if (stop_required) {
                try {
                    provider.StopAdvertising();
                } catch (...) {
                    stop_error = std::current_exception();
                }
            }
        }
        // WinRT can keep reporting Started after a successful StopAdvertising, even
        // with the status handler still registered. Drain this retired generation
        // and release the provider without waiting for a Stopped transition.
        const auto deadline = std::chrono::steady_clock::now() + kBleDrainTimeout;
        writes_drained = drain_ble_writes(deadline);
        std::unique_lock callbacks(g_cccd_callbacks, std::defer_lock);
        callbacks_drained = callbacks.try_lock_until(deadline);
    }

    try { if (control && g_subscribed_token.value != 0) control.SubscribedClientsChanged(g_subscribed_token); } catch (...) {}
    try { if (provider && g_status_token.value != 0) provider.AdvertisementStatusChanged(g_status_token); } catch (...) {}
    g_subscribed_token = {};
    g_status_token = {};
    retire(subscriber, true);
    if (!confirm && provider) {
        try { provider.StopAdvertising(); } catch (...) {}
    }
    subscriber = {};
    control = nullptr;
    provider = nullptr;

    if (stop_error) std::rethrow_exception(stop_error);
    if (!writes_drained) throw std::runtime_error("Windows BLE writes did not drain during stop");
    if (!callbacks_drained) throw std::runtime_error("Windows BLE CCCD callbacks did not drain during stop");
}

void nl_ble_stop_v2() {
    stop_ble(false);
}

int32_t nl_ble_stop_confirmed_v3() {
    return guarded([] {
        ensure_apartment();
        stop_ble(true);
    });
}

int32_t nl_ble_discovery_scan_start_v5(uint64_t generation) {
    if (!generation) return -1;
    return start_scan(generation);
}

int32_t nl_ble_discovery_advertise_v5(uint64_t generation, const uint8_t* hint, int32_t length) {
    if (!generation || !hint || length != nl_ble::discovery_hint{}.size()) return -1;
    return start_ble(hint, length, generation);
}

int32_t nl_ble_discovery_connect_v5(uint64_t generation, uint64_t candidate, const uint8_t* hint, int32_t length) {
    std::lock_guard lifecycle(g_ble_lifecycle);
    return guarded([&] {
        if (!hint || length != nl_ble::discovery_hint{}.size()) throw std::invalid_argument("Invalid BLE discovery hint");
        const auto expected = nl_ble::decode_discovery_hint({hint, static_cast<size_t>(length)});
        if (!expected) throw std::invalid_argument("Invalid BLE discovery hint");
        if (!generation || generation != g_discovery_scan_generation || g_discovery_adv_generation ||
                !g_central || !g_central->connect(candidate, expected)) {
            throw std::runtime_error("Windows BLE discovery candidate unavailable or changed");
        }
        std::lock_guard lock(g_mutex);
        g_discovery_scan_inbox.clear_discoveries();
    });
}

int32_t nl_ble_discovery_send_v5(uint64_t generation, uint64_t link, const uint8_t* value, int32_t length) {
    std::lock_guard lifecycle(g_ble_lifecycle);
    return guarded([&] {
        if (generation && generation == g_discovery_adv_generation) {
            notify_ble(link, value, length);
        } else if (!generation || generation != g_discovery_scan_generation ||
                !g_central || !g_central->write(link, value, length)) {
            throw std::runtime_error("Windows BLE discovery write failed");
        }
    });
}

int32_t nl_ble_discovery_disconnect_v5(uint64_t generation, uint64_t link) {
    std::lock_guard lifecycle(g_ble_lifecycle);
    return guarded([&] {
        if (generation && generation == g_discovery_adv_generation) {
            disconnect_ble(link);
        } else if (!generation || generation != g_discovery_scan_generation || !g_central || !g_central->disconnect(link)) {
            throw std::runtime_error("Windows BLE discovery link is closed");
        }
    });
}

int32_t nl_ble_discovery_stop_confirmed_v5(uint64_t generation) {
    std::lock_guard lifecycle(g_ble_lifecycle);
    return guarded([&] {
        if (!generation) throw std::invalid_argument("Invalid BLE discovery generation");
        if (generation == g_discovery_scan_generation) stop_central(true);
        if (generation == g_discovery_adv_generation) stop_discovery_advertising();
    });
}

int32_t nl_ble_discovery_poll_v5(uint64_t* generation, int32_t* type, uint64_t* link, uint8_t* payload,
        int32_t capacity, int32_t* length, int32_t timeout_ms) {
    if (!generation || !type || !link || !payload || capacity < nl_ble::max_value || !length) return -1;
    std::unique_lock lock(g_mutex);
    const auto scan = g_discovery_scan_generation;
    const auto adv = g_discovery_adv_generation;
    g_events_changed.wait_for(lock, std::chrono::milliseconds(std::clamp(timeout_ms, 0, 1000)), [scan, adv] {
        return (scan && g_discovery_scan_inbox.front()) || (adv && g_inbox.front()) ||
            scan != g_discovery_scan_generation || adv != g_discovery_adv_generation;
    });
    if (adv && adv == g_discovery_adv_generation && g_inbox.front()) {
        *generation = adv;
        return poll_from(g_inbox, type, link, payload, length);
    }
    if (scan && scan == g_discovery_scan_generation && g_discovery_scan_inbox.front()) {
        *generation = scan;
        return poll_from(g_discovery_scan_inbox, type, link, payload, length);
    }
    return 0;
}


namespace {
std::string connected_ssid() {
    HANDLE client = nullptr;
    DWORD negotiated = 0;
    PWLAN_INTERFACE_INFO_LIST interfaces = nullptr;
    std::string result;
    if (WlanOpenHandle(2, nullptr, &negotiated, &client) != ERROR_SUCCESS) return result;
    if (WlanEnumInterfaces(client, nullptr, &interfaces) == ERROR_SUCCESS) {
        for (DWORD index = 0; index < interfaces->dwNumberOfItems && result.empty(); ++index) {
            auto& item = interfaces->InterfaceInfo[index];
            if (item.isState != wlan_interface_state_connected) continue;
            PVOID data = nullptr;
            DWORD size = 0;
            WLAN_OPCODE_VALUE_TYPE opcode = wlan_opcode_value_type_invalid;
            if (WlanQueryInterface(client, &item.InterfaceGuid, wlan_intf_opcode_current_connection, nullptr,
                    &size, &data, &opcode) == ERROR_SUCCESS) {
                auto connection = static_cast<WLAN_CONNECTION_ATTRIBUTES*>(data);
                auto& ssid = connection->wlanAssociationAttributes.dot11Ssid;
                result.assign(reinterpret_cast<char*>(ssid.ucSSID), ssid.uSSIDLength);
                WlanFreeMemory(data);
            }
        }
        WlanFreeMemory(interfaces);
    }
    WlanCloseHandle(client, nullptr);
    return result;
}
}

int32_t nl_lan_info(char* ipv4, int32_t ipv4_capacity, uint8_t* ssid, int32_t ssid_capacity) {
    // ipv4 receives a comma-separated list: Wi-Fi addresses first, then Ethernet.
    if (ipv4 == nullptr || ipv4_capacity < INET_ADDRSTRLEN || ssid == nullptr || ssid_capacity < DOT11_SSID_MAX_LENGTH) {
        set_error("LAN info output buffer is too small");
        return -1;
    }
    ULONG adapter_size = 16 * 1024;
    std::vector<uint8_t> adapter_buffer(adapter_size);
    auto adapters = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(adapter_buffer.data());
    ULONG flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    DWORD adapter_result = GetAdaptersAddresses(AF_INET, flags, nullptr, adapters, &adapter_size);
    if (adapter_result == ERROR_BUFFER_OVERFLOW) {
        adapter_buffer.resize(adapter_size);
        adapters = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(adapter_buffer.data());
        adapter_result = GetAdaptersAddresses(AF_INET, flags, nullptr, adapters, &adapter_size);
    }
    if (adapter_result != NO_ERROR) {
        set_error("Unable to enumerate LAN addresses");
        return -1;
    }
    std::vector<std::string> wifi;
    std::vector<std::string> ethernet;
    for (auto adapter = adapters; adapter != nullptr; adapter = adapter->Next) {
        if (adapter->OperStatus != IfOperStatusUp) continue;
        bool is_wifi = adapter->IfType == IF_TYPE_IEEE80211;
        bool is_ethernet = adapter->IfType == IF_TYPE_ETHERNET_CSMACD;
        if (!is_wifi && !is_ethernet) continue;
        // Skip Hyper-V/WSL/VPN virtual switches; they are not reachable from the Note.
        std::wstring description = adapter->Description ? adapter->Description : L"";
        if (description.find(L"Hyper-V") != std::wstring::npos ||
            description.find(L"Virtual") != std::wstring::npos ||
            description.find(L"VPN") != std::wstring::npos) {
            continue;
        }
        if (adapter->FirstGatewayAddress == nullptr) continue;
        for (auto address = adapter->FirstUnicastAddress; address != nullptr; address = address->Next) {
            if (address->Address.lpSockaddr == nullptr || address->Address.lpSockaddr->sa_family != AF_INET) continue;
            auto value = reinterpret_cast<sockaddr_in*>(address->Address.lpSockaddr);
            char text[INET_ADDRSTRLEN]{};
            if (InetNtopA(AF_INET, &value->sin_addr, text, sizeof(text)) == nullptr) continue;
            std::string host(text);
            if (host.rfind("169.254.", 0) == 0) continue;
            (is_wifi ? wifi : ethernet).push_back(host);
        }
    }
    std::string joined;
    for (auto const* list : {&wifi, &ethernet}) {
        for (auto const& host : *list) {
            if (!joined.empty()) joined += ',';
            joined += host;
        }
    }
    if (joined.empty()) {
        set_error("No LAN IPv4 address is available");
        return -1;
    }
    if (static_cast<int32_t>(joined.size()) >= ipv4_capacity) {
        joined.resize(static_cast<size_t>(ipv4_capacity - 1));
        auto comma = joined.rfind(',');
        if (comma != std::string::npos) joined.resize(comma);
    }
    std::memcpy(ipv4, joined.c_str(), joined.size() + 1);
    auto name = connected_ssid();
    auto ssid_length = static_cast<int32_t>(std::min<size_t>(name.size(), static_cast<size_t>(ssid_capacity)));
    if (ssid_length > 0) std::memcpy(ssid, name.data(), static_cast<size_t>(ssid_length));
    return ssid_length;
}

int32_t nl_protect(const uint8_t* input, int32_t input_length, uint8_t* output, int32_t output_capacity) {
    if (input_length < 0 || (input_length > 0 && input == nullptr)) {
        set_error("Invalid DPAPI input");
        return -1;
    }
    DATA_BLOB source{static_cast<DWORD>(input_length), const_cast<BYTE*>(input)};
    DATA_BLOB encrypted{};
    if (!CryptProtectData(&source, L"Peer transport data", nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &encrypted)) {
        set_error("CryptProtectData failed");
        return -1;
    }
    int result = copy_blob(encrypted, output, output_capacity);
    LocalFree(encrypted.pbData);
    return result;
}

int32_t nl_unprotect(const uint8_t* input, int32_t input_length, uint8_t* output, int32_t output_capacity) {
    if (input_length < 0 || (input_length > 0 && input == nullptr)) {
        set_error("Invalid DPAPI input");
        return -1;
    }
    DATA_BLOB source{static_cast<DWORD>(input_length), const_cast<BYTE*>(input)};
    DATA_BLOB decrypted{};
    if (!CryptUnprotectData(&source, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &decrypted)) {
        set_error("CryptUnprotectData failed");
        return -1;
    }
    int result = copy_blob(decrypted, output, output_capacity);
    if (decrypted.pbData != nullptr) {
        SecureZeroMemory(decrypted.pbData, decrypted.cbData);
    }
    LocalFree(decrypted.pbData);
    return result;
}

int32_t nl_last_error(char* output, int32_t capacity) {
    std::lock_guard lock(g_mutex);
    if (output == nullptr || capacity <= static_cast<int32_t>(g_last_error.size())) return -static_cast<int32_t>(g_last_error.size() + 1);
    std::memcpy(output, g_last_error.c_str(), g_last_error.size() + 1);
    return static_cast<int32_t>(g_last_error.size());
}

void nl_shutdown() {
    std::lock_guard lifecycle(g_ble_lifecycle);
    if (g_discovery_scan_generation) nl_ble_discovery_stop_confirmed_v5(g_discovery_scan_generation);
    if (g_discovery_adv_generation) nl_ble_discovery_stop_confirmed_v5(g_discovery_adv_generation);
    nl_ble_central_stop_confirmed_v4();
    nl_ble_stop_v2();
}
