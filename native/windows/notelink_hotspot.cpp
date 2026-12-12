#include "notelink_windows.h"

#include <windows.h>
#include <netcon.h>
#include <oleauto.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Networking.Connectivity.h>
#include <winrt/Windows.Networking.NetworkOperators.h>
#include <algorithm>
#include <future>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>

using namespace winrt;
using namespace Windows::Networking::Connectivity;
using namespace Windows::Networking::NetworkOperators;

namespace {
std::mutex hotspot_mutex;
NetworkOperatorTetheringManager owned_manager{nullptr};
uint64_t owner = 0;
uint64_t next_owner = 0;

NetworkOperatorTetheringManager manager() {
    auto profile = NetworkInformation::GetInternetConnectionProfile();
    if (!profile) throw std::runtime_error("Windows has no active Internet connection profile.");
    return NetworkOperatorTetheringManager::CreateFromConnectionProfile(profile);
}

struct Variant {
    VARIANT value{};
    ~Variant() { VariantClear(&value); }
};

std::optional<GUID> private_adapter() {
    com_ptr<INetSharingManager> sharing;
    check_hresult(CoCreateInstance(__uuidof(NetSharingManager), nullptr, CLSCTX_ALL,
        __uuidof(INetSharingManager), sharing.put_void()));
    com_ptr<INetSharingPrivateConnectionCollection> collection;
    check_hresult(sharing->get_EnumPrivateConnections(ICSSC_ENABLED, collection.put()));
    com_ptr<IUnknown> unknown;
    check_hresult(collection->get__NewEnum(unknown.put()));
    auto connections = unknown.as<IEnumVARIANT>();
    std::optional<GUID> result;
    while (true) {
        Variant variant;
        auto hr = connections->Next(1, &variant.value, nullptr);
        check_hresult(hr);
        if (hr == S_FALSE) break;
        IUnknown* item = nullptr;
        if (variant.value.vt == VT_UNKNOWN) item = variant.value.punkVal;
        if (variant.value.vt == VT_DISPATCH) item = variant.value.pdispVal;
        if (!item) continue;
        com_ptr<INetConnection> connection;
        check_hresult(item->QueryInterface(__uuidof(INetConnection), connection.put_void()));
        com_ptr<INetConnectionProps> properties;
        check_hresult(sharing->get_NetConnectionProps(connection.get(), properties.put()));
        NETCON_STATUS status{};
        check_hresult(properties->get_Status(&status));
        if (status != NCS_CONNECTED) continue;
        BSTR id = nullptr;
        check_hresult(properties->get_Guid(&id));
        auto guid = GUID{};
        auto parse_result = CLSIDFromString(id, &guid);
        SysFreeString(id);
        check_hresult(parse_result);
        if (result && !IsEqualGUID(*result, guid)) {
            throw std::runtime_error("Windows reports multiple connected private sharing interfaces.");
        }
        result = guid;
    }
    return result;
}

void check_result(NetworkOperatorTetheringOperationResult const& result) {
    if (result.Status() != TetheringOperationStatus::Success) {
        throw std::runtime_error("Windows tethering error " +
            std::to_string(static_cast<int>(result.Status())) + " " +
            to_string(result.AdditionalErrorMessage()));
    }
}

struct Apartment {
    Apartment() { init_apartment(apartment_type::multi_threaded); }
    ~Apartment() { uninit_apartment(); }
};

void write_guid(GUID const& guid, uint8_t* bytes) {
    for (int i = 0; i < 4; ++i) bytes[i] = static_cast<uint8_t>(guid.Data1 >> (24 - 8 * i));
    bytes[4] = static_cast<uint8_t>(guid.Data2 >> 8);
    bytes[5] = static_cast<uint8_t>(guid.Data2);
    bytes[6] = static_cast<uint8_t>(guid.Data3 >> 8);
    bytes[7] = static_cast<uint8_t>(guid.Data3);
    std::copy_n(guid.Data4, 8, bytes + 8);
}
}

int32_t nl_mobile_hotspot(uint32_t operation, uint64_t* token, uint32_t* active,
    uint8_t* guid, char* error, uint32_t capacity) {
    if (!token || !active || !guid || !error || !capacity || operation > 2) return -1;
    error[0] = '\0';
    *active = 0;
    std::fill_n(guid, 16, uint8_t{0});
    const auto write_error = [&](std::string const& message) {
        auto count = std::min<size_t>(capacity - 1, message.size());
        std::copy_n(message.data(), count, error);
        error[count] = '\0';
    };
    try {
        // A worker gives both WinRT blocking waits and ICS COM a known MTA.
        // Keep ownership and all calls serialized across bridge users.
        std::async(std::launch::async, [&] {
            Apartment apartment;
            std::lock_guard lock(hotspot_mutex);
            if (operation == 2) {
                if (*token && *token == owner) {
                    if (owned_manager.TetheringOperationalState() != TetheringOperationalState::Off) {
                        check_result(owned_manager.StopTetheringAsync().get());
                    }
                    owned_manager = nullptr;
                    owner = 0;
                }
                *token = 0;
                return;
            }
            auto tethering = owner && *token == owner ? owned_manager : manager();
            auto state = tethering.TetheringOperationalState();
            if (state == TetheringOperationalState::Off && owner && *token == owner) {
                owned_manager = nullptr;
                owner = 0;
                *token = 0;
            }
            if (operation == 1 && state != TetheringOperationalState::On) {
                if (state != TetheringOperationalState::Off) {
                    throw std::runtime_error("Windows Mobile Hotspot is changing state.");
                }
                if (owner) throw std::runtime_error("Another controller owns Windows Mobile Hotspot.");
                check_result(tethering.StartTetheringAsync().get());
                if (++next_owner == 0) ++next_owner;
                owner = *token = next_owner;
                owned_manager = tethering;
                state = tethering.TetheringOperationalState();
            }
            *active = state == TetheringOperationalState::On;
            if (*active) {
                if (auto private_guid = private_adapter()) write_guid(*private_guid, guid);
            }
        }).get();
        return 0;
    } catch (hresult_error const& ex) {
        write_error(to_string(ex.message()));
    } catch (std::exception const& ex) {
        write_error(ex.what());
    } catch (...) {
        write_error("Unknown Windows Mobile Hotspot error.");
    }
    return -1;
}


