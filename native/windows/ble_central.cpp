#include "ble_central.hpp"
#include "ble_central_state.hpp"

#include <windows.h>
#include <winrt/Windows.Devices.Bluetooth.Advertisement.h>
#include <winrt/Windows.Devices.Bluetooth.GenericAttributeProfile.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Storage.Streams.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <condition_variable>
#include <mutex>
#include <optional>
#include <stdexcept>

using namespace winrt;
using namespace Windows::Devices::Bluetooth;
using namespace Windows::Devices::Bluetooth::Advertisement;
using namespace Windows::Devices::Bluetooth::GenericAttributeProfile;
using namespace Windows::Foundation;
using namespace Windows::Storage::Streams;
using namespace std::chrono_literals;

namespace {
const guid service_uuid{L"b6e4f100-77b7-4d35-9f52-3b4be45c3010"};
const guid control_uuid{L"b6e4f110-77b7-4d35-9f52-3b4be45c3010"};
using clock_type = std::chrono::steady_clock;
using WatcherStatus = BluetoothLEAdvertisementWatcherStatus;
constexpr auto startup_timeout = 1500ms;
constexpr auto stop_timeout = 2250ms;
constexpr auto watcher_poll = 10ms;
constexpr auto write_timeout = 2s;
constexpr auto connect_timeout = 20s;
bool tracing() {
    wchar_t value[2]{};
    return GetEnvironmentVariableW(L"PEER_BLE_TRACE", value, 2) == 1 && value[0] == L'1';
}
void trace_step(const char* phase) {
    if (tracing()) std::fprintf(stderr, "BLE %s\n", phase);
}
std::atomic<uint64_t> next_candidate{0};
std::atomic<uint64_t> next_link{0};

template <typename Cancel>
auto await_operation(const auto& operation, clock_type::time_point until, Cancel cancelled) {
    // Keep the operation and its parents on the worker until WinRT retires it.
    // A concurrent stop reports failure if retirement exceeds its own budget.
    if (!nl_ble::retire_async([&] { return operation.Status() == AsyncStatus::Started; },
        [&] { return cancelled() || clock_type::now() >= until; },
        [&] { try { operation.Cancel(); } catch (...) {} },
        [] { std::this_thread::sleep_for(10ms); })) {
        throw std::runtime_error("Windows BLE operation expired");
    }
    return operation.GetResults();
}

void require(bool valid) {
    if (!valid) throw std::runtime_error("Windows BLE Central operation failed");
}

std::optional<nl_ble::discovery_hint> advertised_hint(BluetoothLEAdvertisement const& advertisement,
        std::vector<uint8_t>& name) {
    std::optional<nl_ble::discovery_hint> hint;
    const auto merge = [&hint](auto candidate) {
        if (!candidate) return true;
        if (hint && *hint != *candidate) return false;
        hint = *candidate;
        return true;
    };
    for (auto const& uuid : advertisement.ServiceUuids()) {
        if (!merge(nl_ble::discovery_from_uuid(uuid))) return std::nullopt;
    }
    for (auto const& section : advertisement.DataSections()) {
        const auto type = section.DataType();
        if (type != 0x06 && type != 0x07 && type != 0x21) continue;
        const auto buffer = section.Data();
        if (!buffer || buffer.Length() < 16 || buffer.Length() > 254) continue;
        std::vector<uint8_t> bytes(buffer.Length());
        DataReader::FromBuffer(buffer).ReadBytes(bytes);
        const auto data = std::span<const uint8_t>(bytes);
        if (type == 0x21) {
            const auto candidate = nl_ble::discovery_from_ad_uuid(data.first<16>());
            if (!merge(candidate)) return std::nullopt;
            if (candidate && data.size() > 16 && data.size() <= 64) name.assign(bytes.begin() + 16, bytes.end());
            continue;
        }
        if (data.size() % 16 != 0) continue;
        for (size_t offset = 0; offset < data.size(); offset += 16) {
            if (!merge(nl_ble::discovery_from_ad_uuid(data.subspan(offset).first<16>()))) return std::nullopt;
        }
    }
    return hint;
}
}

namespace nl_ble {
struct central::state : std::enable_shared_from_this<state> {
    struct address {
        uint64_t value;
        BluetoothAddressType type;
        bool operator==(const address&) const = default;
    };
    struct selection {
        address remote;
        guid uuid;
    };

    explicit state(sink publish, bool discovery) : publish(std::move(publish)), discovery(discovery) {}

    std::mutex mutex;
    std::condition_variable changed;
    sink publish;
    const bool discovery;
    std::atomic<bool> retired{false};
    bool started = false;
    bool finished = false;
    bool clean = false;
    watcher_stop watcher_status;
    bool scanning = false;
    bool received = false;
    bool matched = false;
    bool disconnect_pending = false;
    att_link att;
    candidate_table<address> candidates;
    discovery_candidates<address> dynamic_candidates;
    std::optional<selection> target;
    uint64_t link = 0;
    std::vector<uint8_t> pending_write;
    bool writing = false;
    bool written = false;

    // Only the worker accesses these objects. Callbacks operate on the state above.
    bool start_called = false;
    BluetoothLEAdvertisementWatcher watcher{nullptr};
    BluetoothLEDevice device{nullptr};
    GattDeviceService service{nullptr};
    GattCharacteristic control{nullptr};
    GattSession session{nullptr};
    event_token receive_token{}, stop_token{}, notify_token{}, status_token{}, mtu_token{};
    bool subscription_attempted = false;

    void emit(event value) {
        if (!retired && !publish(std::move(value))) {
            retired = true;
            changed.notify_all();
        }
    }

    void start_watcher() {
        watcher = BluetoothLEAdvertisementWatcher();
        watcher.ScanningMode(BluetoothLEScanningMode::Active);
        auto weak = weak_from_this();
        stop_token = watcher.Stopped([weak](auto const&, auto const& args) {
            if (auto self = weak.lock()) {
                std::lock_guard lock(self->mutex);
                self->watcher_status.stopped(args.Error() == BluetoothError::Success);
                self->changed.notify_all();
            }
        });
        receive_token = watcher.Received([weak](auto const&, auto const& args) {
            try {
                auto self = weak.lock();
                if (!self) return;
                std::lock_guard lock(self->mutex);
                if (self->retired || !self->scanning || self->target) return;
                if (self->discovery && !self->received) {
                    self->received = true;
                    trace_step("discovery watcher delivered its first Received callback");
                    self->changed.notify_all();
                }
                const address observed{args.BluetoothAddress(), args.BluetoothAddressType()};
                if (observed.value == 0) return;
                if (self->discovery) {
                    std::vector<uint8_t> name;
                    const auto hint = advertised_hint(args.Advertisement(), name);
                    if (!hint) return;
                    const auto connectable = args.AdvertisementType() == BluetoothLEAdvertisementType::ScanResponse
                        ? connectability::unknown : args.IsConnectable() ? connectability::yes : connectability::no;
                    if (!self->matched) {
                        self->matched = true;
                        trace_step(connectable == connectability::yes ? "first matching discovery packet is connectable" :
                            connectable == connectability::no ? "first matching discovery packet is non-connectable" :
                            "first matching discovery packet is a scan response");
                    }
                    if (const auto update = self->dynamic_candidates.observe(observed,
                            {*hint, args.RawSignalStrengthInDBm(), connectable, std::move(name)}, clock_type::now(),
                            [] { return ++next_candidate; })) {
                        self->emit({discovery_candidate, update->first, update->second.encode()});
                    }
                    return;
                }
                const auto uuids = args.Advertisement().ServiceUuids();
                const auto service_matches = std::find(uuids.begin(), uuids.end(), service_uuid) != uuids.end();
                if (const auto id = self->candidates.observe(service_matches, observed, [] { return ++next_candidate; }))
                    self->emit({candidate, id, {}});
            } catch (const hresult_error& error) {
                // An invalid advertisement belongs to this event alone. The
                // Stopped callback still handles actual radio transitions.
                if (error.code() == E_INVALIDARG || error.code() == E_BOUNDS) return;
                if (auto self = weak.lock()) {
                    std::lock_guard lock(self->mutex);
                    self->emit({failed, 0, {}});
                }
            } catch (...) {
                if (auto self = weak.lock()) {
                    std::lock_guard lock(self->mutex);
                    self->emit({failed, 0, {}});
                }
            }
        });
        {
            std::lock_guard lock(mutex);
            require(!retired);
            scanning = true;
        }
        start_called = true;
        try {
            watcher.Start();
        } catch (...) {
            // With the radio disabled Start may reject synchronously without
            // ever leaving Created. No Stopped callback exists in this case.
            if (watcher.Status() == WatcherStatus::Created) start_called = false;
            throw;
        }
        const auto deadline = clock_type::now() + startup_timeout;
        std::unique_lock lock(mutex);
        for (;;) {
            const auto status = watcher.Status();
            require(!retired && !watcher_status.aborted && status != WatcherStatus::Aborted &&
                status != WatcherStatus::Stopped);
            // WinRT can deliver Received while Status still reads Created.
            // The handler keeps those candidates while we wait for Started.
            if (status == WatcherStatus::Started) {
                started = true;
                changed.notify_all();
                return;
            }
            const auto now = clock_type::now();
            require(now < deadline);
            changed.wait_until(lock, std::min(deadline, now + watcher_poll));
        }
    }

    void stop_watcher() {
        if (!watcher) return;
        const auto deadline = clock_type::now() + stop_timeout;
        std::optional<WatcherStatus> stop_attempt;
        std::unique_lock lock(mutex);
        scanning = false;
        while (start_called && !watcher_status.confirmed) {
            const auto status = watcher.Status();
            if (status == WatcherStatus::Stopped || status == WatcherStatus::Aborted) {
                watcher_status.stopped(status == WatcherStatus::Stopped);
                break;
            }
            const auto now = clock_type::now();
            require(now < deadline);
            // Stop can have no effect while Start is still transitioning.
            // Ask again if we later observe Started.
            if (!stop_attempt || (*stop_attempt == WatcherStatus::Created && status == WatcherStatus::Started)) {
                stop_attempt = status;
                watcher_status.requested = true;
                lock.unlock();
                try {
                    watcher.Stop();
                } catch (const hresult_error&) {
                    // The framework may have advanced to Stopping or Stopped
                    // between the status read and Stop. Require confirmation.
                }
                lock.lock();
                if (watcher_status.confirmed) break;
            }
            changed.wait_until(lock, std::min(deadline, now + watcher_poll));
        }
        lock.unlock();
        if (receive_token.value) watcher.Received(std::exchange(receive_token, {}));
        if (stop_token.value) watcher.Stopped(std::exchange(stop_token, {}));
        watcher = nullptr;
    }

    void establish(selection selected) {
        const auto remote = selected.remote;
        stop_watcher();
        { std::lock_guard lock(mutex); require(!retired && !watcher_status.aborted); }
        const auto deadline = clock_type::now() + connect_timeout;
        const auto cancelled = [&] { return retired.load(); };
        trace_step("open");
        auto open = remote.type == BluetoothAddressType::Unspecified
            ? BluetoothLEDevice::FromBluetoothAddressAsync(remote.value)
            : BluetoothLEDevice::FromBluetoothAddressAsync(remote.value, remote.type);
        device = await_operation(open, deadline, cancelled);
        require(static_cast<bool>(device));
        // Dynamic services change UUID on every round. Enumerate the
        // uncached services once and accept only the exact advertised UUID.
        trace_step("enumerating services");
        auto services = await_operation(device.GetGattServicesAsync(BluetoothCacheMode::Uncached), deadline, cancelled);
        require(services.Status() == GattCommunicationStatus::Success);
        for (auto const& candidate : services.Services()) {
            if (candidate.Uuid() != selected.uuid) continue;
            require(!service);
            service = candidate;
        }
        require(static_cast<bool>(service));
        trace_step("control characteristic");
        auto characteristics = await_operation(service.GetCharacteristicsForUuidAsync(control_uuid, BluetoothCacheMode::Uncached),
            deadline, cancelled);
        require(characteristics.Status() == GattCommunicationStatus::Success && characteristics.Characteristics().Size() == 1);
        control = characteristics.Characteristics().GetAt(0);
        constexpr auto required = GattCharacteristicProperties::Write | GattCharacteristicProperties::Notify;
        require((control.CharacteristicProperties() & required) == required);
        session = service.Session();
        require(static_cast<bool>(session));
        auto weak = weak_from_this();
        status_token = device.ConnectionStatusChanged([weak](auto const& sender, auto const&) {
            if (auto self = weak.lock()) {
                try {
                    std::lock_guard lock(self->mutex);
                    if (self->retired || !self->att.ready ||
                        sender.ConnectionStatus() != BluetoothConnectionStatus::Disconnected) return;
                    self->disconnect_pending = true;
                    self->close_event();
                    self->changed.notify_all();
                } catch (...) {}
            }
        });
        mtu_token = session.MaxPduSizeChanged([weak](auto const& sender, auto const&) {
            if (auto self = weak.lock()) {
                try {
                    std::lock_guard lock(self->mutex);
                    const auto value = sender.MaxPduSize();
                    if (self->retired || !self->att.ready || self->att.closed || value == self->att.mtu) return;
                    if (!att_link::valid_mtu(value)) { self->emit({failed, self->link, {}}); return; }
                    self->att.mtu = value;
                    self->emit({mtu, self->link, encode_mtu(value)});
                } catch (...) {}
            }
        });
        notify_token = control.ValueChanged([weak](auto const&, auto const& args) {
            if (auto self = weak.lock()) {
                std::lock_guard lock(self->mutex);
                if (self->retired || !self->att.ready || self->att.closed) return;
                try {
                    const auto reader = DataReader::FromBuffer(args.CharacteristicValue());
                    const auto size = reader.UnconsumedBufferLength();
                    if (size == 0 || size > max_value) { self->emit({failed, self->link, {}}); return; }
                    std::vector<uint8_t> value(size);
                    reader.ReadBytes(value);
                    self->emit({record, self->link, std::move(value)});
                } catch (...) { self->emit({failed, self->link, {}}); }
            }
        });
        trace_step("subscribe");
        subscription_attempted = true;
        const auto status = await_operation(control.WriteClientCharacteristicConfigurationDescriptorAsync(
            GattClientCharacteristicConfigurationDescriptorValue::Notify), deadline, cancelled);
        std::lock_guard lock(mutex);
        require(!retired && device.ConnectionStatus() == BluetoothConnectionStatus::Connected);
        require(att.subscribed(status == GattCommunicationStatus::Success, session.MaxPduSize()));
        trace_step("ready");
        emit({ready, link, encode_mtu(att.mtu)});
    }

    void close_event() {
        if (att.deliver_close()) emit({closed, link, {}});
    }

    void release_link() {
        if (!device) return;
        {
            // Drain admitted callbacks before revoking handlers and releasing WinRT objects.
            std::lock_guard lock(mutex);
            att.ready = false;
        }
        if (subscription_attempted) {
            try {
                if (device.ConnectionStatus() == BluetoothConnectionStatus::Connected) {
                    const auto status = await_operation(control.WriteClientCharacteristicConfigurationDescriptorAsync(
                        GattClientCharacteristicConfigurationDescriptorValue::None), clock_type::now() + 1s, [] { return false; });
                    require(status == GattCommunicationStatus::Success ||
                        device.ConnectionStatus() == BluetoothConnectionStatus::Disconnected);
                }
            } catch (...) {
                // Android can close its server concurrently with CCCD removal. Explicit
                // local session closure still retires the subscription below.
            }
        }
        std::exception_ptr failed_step;
        const auto attempt = [&](auto&& step) {
            try { step(); }
            catch (...) { if (!failed_step) failed_step = std::current_exception(); }
        };
        if (notify_token.value) attempt([&] { control.ValueChanged(std::exchange(notify_token, {})); });
        if (status_token.value) attempt([&] { device.ConnectionStatusChanged(std::exchange(status_token, {})); });
        if (mtu_token.value) attempt([&] { session.MaxPduSizeChanged(std::exchange(mtu_token, {})); });
        if (session) {
            attempt([&] { if (session.CanMaintainConnection()) session.MaintainConnection(false); });
            attempt([&] { session.Close(); });
        }
        if (service) attempt([&] { service.Close(); });
        attempt([&] { device.Close(); });
        control = nullptr;
        service = nullptr;
        session = nullptr;
        device = nullptr;
        if (failed_step) std::rethrow_exception(failed_step);
    }

    void run_session() {
        start_watcher();
        std::unique_lock lock(mutex);
        const auto done = [&] { return retired || watcher_status.aborted || target; };
        // Started only confirms registration with WinRT. Log a silent watcher
        // without treating a quiet room as a failure or interrupting advertising.
        if (discovery && tracing() &&
                !changed.wait_for(lock, 8s, [&] { return done() || received; })) {
            trace_step("discovery watcher Started but no WinRT Received callback in 8s");
        }
        changed.wait(lock, done);
        if (retired) return;
        require(!watcher_status.aborted && target.has_value());
        const auto selected = *target;
        lock.unlock();
        establish(selected);
        lock.lock();
        for (;;) {
            changed.wait(lock, [&] { return retired || disconnect_pending || writing; });
            if (retired) return;
            if (disconnect_pending) {
                close_event();
                lock.unlock();
                release_link();
                return;
            }
            auto bytes = std::move(pending_write);
            lock.unlock();
            bool success = false;
            try {
                DataWriter writer;
                writer.WriteBytes(bytes);
                auto result = await_operation(control.WriteValueWithResultAsync(writer.DetachBuffer(), GattWriteOption::WriteWithResponse),
                    clock_type::now() + write_timeout, [&] { return retired.load(); });
                success = result.Status() == GattCommunicationStatus::Success;
            } catch (...) {}
            lock.lock();
            written = success;
            writing = false;
            if (!success) emit({failed, link, {}});
            changed.notify_all();
            if (!success) return;
        }
    }

    void run() {
        bool cleaned = false;
        try {
            init_apartment();
            try { run_session(); } catch (...) {
                trace_step("failed");
                // A failure to enqueue a diagnostic must not skip either cleanup step.
                try {
                    std::lock_guard lock(mutex);
                    emit({failed, link, {}});
                } catch (...) {}
            }
            bool released = true;
            try { stop_watcher(); } catch (...) {
                released = false;
                watcher = nullptr;
            }
            try { release_link(); } catch (...) { released = false; }
            {
                std::lock_guard lock(mutex);
                cleaned = watcher_status.released(released, discovery && start_called);
            }
            uninit_apartment();
        } catch (...) {}
        std::lock_guard lock(mutex);
        trace_step(cleaned ? "released" : "release incomplete");
        clean = cleaned;
        finished = true;
        changed.notify_all();
    }
};

central::central(sink publish, bool dynamic_discovery) : state_(std::make_shared<state>(std::move(publish), dynamic_discovery)),
    worker_([state = state_] { state->run(); }) {}

central::~central() {
    // The bridge retains the owning generation until the worker has joined.
    if (worker_.joinable()) std::terminate();
}

bool central::started() {
    std::unique_lock lock(state_->mutex);
    state_->changed.wait_for(lock, 2s, [&] { return state_->started || state_->finished; });
    return state_->started && !state_->watcher_status.aborted && !state_->retired;
}

bool central::connect(uint64_t id, std::optional<discovery_hint> const& expected) {
    std::lock_guard lock(state_->mutex);
    if (state_->retired || !state_->scanning || state_->target || state_->watcher_status.aborted ||
        state_->discovery != expected.has_value()) return false;
    if (expected) {
        const auto selected = state_->dynamic_candidates.select(id, *expected, clock_type::now());
        if (!selected) return false;
        state_->target = state::selection{selected->address, discovery_uuid(selected->hint)};
    } else {
        const auto remote = state_->candidates.select(id);
        if (!remote) return false;
        state_->target = state::selection{*remote, service_uuid};
    }
    state_->link = ++next_link;
    state_->changed.notify_all();
    return true;
}

bool central::has_selection() {
    std::lock_guard lock(state_->mutex);
    return state_->target.has_value();
}

bool central::write(uint64_t link, const uint8_t* bytes, int length) {
    std::unique_lock lock(state_->mutex);
    if (state_->retired || state_->finished || state_->disconnect_pending || state_->writing ||
        state_->link != link || !bytes || !state_->att.can_write(length)) return false;
    state_->pending_write.assign(bytes, bytes + length);
    state_->writing = true;
    state_->written = false;
    state_->changed.notify_all();
    if (state_->changed.wait_for(lock, write_timeout + 500ms, [&] { return !state_->writing || state_->finished || state_->retired; })) {
        return state_->written;
    }
    state_->retired = true;
    state_->changed.notify_all();
    return false;
}

bool central::disconnect(uint64_t link) {
    std::lock_guard lock(state_->mutex);
    if (state_->link != link || (!state_->att.ready && !state_->att.closed) || state_->retired) return false;
    state_->disconnect_pending = true;
    state_->changed.notify_all();
    return true;
}

bool central::stop() {
    std::unique_lock lock(state_->mutex);
    state_->retired = true;
    state_->changed.notify_all();
    if (!state_->changed.wait_for(lock, stop_timeout + 1750ms, [&] { return state_->finished; })) return false;
    lock.unlock();
    if (worker_.joinable()) worker_.join();
    return state_->clean;
}
}
