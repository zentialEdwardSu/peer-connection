#include "pt_wfd_platform.hpp"
#include "pt_wfd_ap_clients.hpp"
#include "pt_wfd_interface.hpp"
#include "pt_wfd_pairing.hpp"
#include "pt_wfd_recovery.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>
#include <iphlpapi.h>
#include <objbase.h>
#include <sddl.h>
#include <wlanapi.h>
#include "pt_wfd_wlan_notification.hpp"
#include <winrt/Windows.Devices.Enumeration.h>
#include <winrt/Windows.Devices.WiFiDirect.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Networking.h>
#include <winrt/Windows.Networking.Connectivity.h>
#include <winrt/Windows.Security.Credentials.h>
#include <deque>
#include <atomic>
#include <filesystem>
#include <iomanip>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <thread>
#include <utility>

namespace pt {
namespace {
using namespace std::chrono_literals;
using namespace winrt;
using namespace Windows::Devices::Enumeration;
using namespace Windows::Devices::WiFiDirect;
using namespace Windows::Foundation;
constexpr auto cleanupBudget = 5s;

struct Handle {
    HANDLE value = nullptr;
    ~Handle() { if (value != nullptr && value != INVALID_HANDLE_VALUE) CloseHandle(value); }
};
struct Wlan {
    HANDLE value = nullptr;
    ~Wlan() { if (value) WlanCloseHandle(value, nullptr); }
};
template<class T> using WlanData = std::unique_ptr<T, decltype(&WlanFreeMemory)>;

Error osError(DWORD code, uint8_t domain = 1) {
    Status status = Internal;
    if (code == ERROR_ACCESS_DENIED) status = Denied;
    if (code == ERROR_NOT_SUPPORTED) status = Unsupported;
    if (code == ERROR_BUSY) status = Busy;
    if (code == ERROR_NOT_FOUND || code == ERROR_INVALID_PARAMETER) status = Interface;
    return {status, domain, code};
}

GUID nativeGuid(const Adapter& bytes) {
    GUID value{};
    for (size_t i = 0; i < 4; ++i) value.Data1 = (value.Data1 << 8) | bytes[i];
    value.Data2 = static_cast<uint16_t>(bytes[4] << 8 | bytes[5]);
    value.Data3 = static_cast<uint16_t>(bytes[6] << 8 | bytes[7]);
    std::copy(bytes.begin() + 8, bytes.end(), value.Data4);
    return value;
}

Bytes wireGuid(const GUID& guid) {
    Bytes result;
    for (int shift : {24, 16, 8, 0}) result.push_back(static_cast<uint8_t>(guid.Data1 >> shift));
    for (int shift : {8, 0}) result.push_back(static_cast<uint8_t>(guid.Data2 >> shift));
    for (int shift : {8, 0}) result.push_back(static_cast<uint8_t>(guid.Data3 >> shift));
    result.insert(result.end(), guid.Data4, guid.Data4 + 8);
    return result;
}

std::wstring hex(std::span<const uint8_t> value) {
    constexpr wchar_t digits[] = L"0123456789abcdef";
    std::wstring result;
    for (const auto byte : value) {
        result.push_back(digits[byte >> 4]);
        result.push_back(digits[byte & 15]);
    }
    return result;
}

std::wstring nonce() {
    Adapter random{};
    if (BCryptGenRandom(nullptr, random.data(), static_cast<ULONG>(random.size()),
                       BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) throw Error{Internal};
    return hex(random);
}

std::wstring userSid() {
    Handle token;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token.value)) throw osError(GetLastError());
    DWORD bytes = 0;
    GetTokenInformation(token.value, TokenUser, nullptr, 0, &bytes);
    Bytes buffer(bytes);
    if (!GetTokenInformation(token.value, TokenUser, buffer.data(), bytes, &bytes)) throw osError(GetLastError());
    PWSTR sid = nullptr;
    if (!ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(buffer.data())->User.Sid, &sid))
        throw osError(GetLastError());
    const std::unique_ptr<wchar_t, decltype(&LocalFree)> guard(sid, LocalFree);
    return sid;
}

struct PrivateSecurity {
    explicit PrivateSecurity(const std::wstring& sid) {
        const auto sddl = L"D:P(A;;GA;;;" + sid + L")";
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.c_str(), SDDL_REVISION_1, &attributes.lpSecurityDescriptor, nullptr)) throw osError(GetLastError());
    }
    ~PrivateSecurity() { LocalFree(attributes.lpSecurityDescriptor); }
    SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), nullptr, FALSE};
};

class Journal {
public:
    Journal(const std::wstring& adapter, const std::wstring& sid) : adapter_(adapter), security_(sid) {
        const DWORD size = GetEnvironmentVariableW(L"LOCALAPPDATA", nullptr, 0);
        if (size == 0 || size > 32767) throw Error{Internal};
        std::wstring directory(size, L'\0');
        const DWORD written = GetEnvironmentVariableW(L"LOCALAPPDATA", directory.data(), size);
        if (!written || written >= size) throw Error{Internal};
        directory.resize(written);
        const std::filesystem::path base(directory);
        if (!base.is_absolute()) throw Error{Internal};
        const auto parent = base / L"BetterHv-PeerTransport-Wireless";
        if (!CreateDirectoryW(parent.c_str(), &security_.attributes) && GetLastError() != ERROR_ALREADY_EXISTS)
            throw osError(GetLastError());
        path_ = parent / (adapter + L".state");
    }

    std::optional<Intent> read() {
        Handle input{CreateFileW(path_.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                FILE_FLAG_OPEN_REPARSE_POINT, nullptr)};
        if (input.value == INVALID_HANDLE_VALUE) {
            if (GetLastError() == ERROR_FILE_NOT_FOUND) return {};
            throw osError(GetLastError());
        }
        BY_HANDLE_FILE_INFORMATION info{};
        if (!GetFileInformationByHandle(input.value, &info) || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT))
            throw Error{Internal};
        std::array<wchar_t, 4096> buffer{};
        DWORD size = 0;
        if (info.nFileSizeHigh || info.nFileSizeLow >= sizeof(buffer) ||
            !ReadFile(input.value, buffer.data(), sizeof(buffer), &size, nullptr) ||
            size != info.nFileSizeLow || size % sizeof(wchar_t)) throw Error{Internal};
        std::wistringstream reader(std::wstring(buffer.data(), size / sizeof(wchar_t)));
        int schema = 0, type = 0;
        long long timestamp = 0;
        std::wstring adapter, phase;
        Intent value{};
        if (!(reader >> schema >> type >> timestamp >> std::quoted(adapter) >> std::quoted(phase)
              >> std::quoted(value.operation) >> std::quoted(value.previous)
              >> std::quoted(value.target) >> std::quoted(value.identity)) ||
            schema != 1 || adapter != adapter_ || phase != L"intent" || timestamp <= 0 ||
            (type != 1 && type != 2) || value.operation.size() != 32 || value.target.empty()) throw Error{Internal};
        value.type = static_cast<IntentType>(type);
        int state = static_cast<int>(Phase::Submitted);
        reader >> std::ws;
        if (!reader.eof() && (!(reader >> state) || state < 0 || state > static_cast<int>(Phase::Restoring)))
            throw Error{Internal};
        value.phase = static_cast<Phase>(state);
        return value;
    }

    void write(const Intent& value, void (*beforeReplace)() = nullptr) {
        const auto temporary = path_.wstring() + L"." + nonce() + L".tmp";
        std::wostringstream writer;
        writer << 1 << L' ' << static_cast<int>(value.type) << L' '
               << std::chrono::system_clock::to_time_t(std::chrono::system_clock::now()) << L' '
               << std::quoted(adapter_) << L' ' << std::quoted(L"intent") << L' '
               << std::quoted(value.operation) << L' ' << std::quoted(value.previous) << L' '
               << std::quoted(value.target) << L' ' << std::quoted(value.identity) << L' '
               << static_cast<int>(value.phase);
        const auto bytes = writer.str();
        try {
            {
                Handle output{CreateFileW(temporary.c_str(), GENERIC_WRITE, 0, &security_.attributes, CREATE_NEW,
                                          FILE_ATTRIBUTE_NORMAL, nullptr)};
                if (output.value == INVALID_HANDLE_VALUE) throw osError(GetLastError());
                const auto count = static_cast<DWORD>(bytes.size() * sizeof(wchar_t));
                DWORD written = 0;
                if (!WriteFile(output.value, bytes.data(), count, &written, nullptr) ||
                    written != count || !FlushFileBuffers(output.value)) throw osError(GetLastError());
            }
            if (beforeReplace) beforeReplace();
            if (!MoveFileExW(temporary.c_str(), path_.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
                throw osError(GetLastError());
        } catch (...) {
            DeleteFileW(temporary.c_str());
            throw;
        }
    }

#ifdef PT_WFD_TEST_JOURNAL
    const auto& file() const { return path_; }
#endif

    void clear() {
        if (!DeleteFileW(path_.c_str()) && GetLastError() != ERROR_FILE_NOT_FOUND) throw osError(GetLastError());
    }

private:
    std::wstring adapter_;
    PrivateSecurity security_;
    std::filesystem::path path_;
};

struct AdapterLock {
    Handle handle;
    explicit AdapterLock(const std::wstring& adapter, const std::wstring& sid) {
        PrivateSecurity security(sid);
        const auto name = LR"(Global\BetterHv.PeerTransport.WFD.)" + sid + L"." + adapter;
        handle.value = CreateMutexW(&security.attributes, FALSE, name.c_str());
        if (!handle.value) throw osError(GetLastError());
        const auto result = WaitForSingleObject(handle.value, 0);
        if (result != WAIT_OBJECT_0 && result != WAIT_ABANDONED) throw Error{Busy};
    }
    ~AdapterLock() { ReleaseMutex(handle.value); }
};

template<class Async>
auto await(Async operation, Operation* state, Clock::time_point cleanupDeadline = Clock::now() + cleanupBudget) {
    try {
        while (operation.Status() == AsyncStatus::Started) {
            if (state) state->checkpoint();
            else if (Clock::now() >= cleanupDeadline) throw Error{Timeout};
            std::this_thread::sleep_for(20ms);
        }
        if (state) state->checkpoint();
        return operation.GetResults();
    } catch (const hresult_error& error) {
        const auto hr = static_cast<uint32_t>(error.code().value);
        if (hr == E_ACCESSDENIED) throw Error{Denied, 2, hr};
        if (hr == HRESULT_FROM_WIN32(ERROR_NOT_FOUND)) throw Error{Interface, 2, hr};
        throw Error{Internal, 2, hr};
    } catch (...) {
        try { operation.Cancel(); } catch (...) {}
        throw;
    }
}

using Address = Bytes;
struct InterfaceAddress {
    NET_LUID luid;
    NET_IFINDEX index;
    Address ip;
    bool fromDhcp;
    ULONG leaseLifetime;
};

Address sockaddrBytes(const SOCKADDR* address) {
    if (!address) return {};
    if (address->sa_family == AF_INET) {
        const auto* value = reinterpret_cast<const uint8_t*>(&reinterpret_cast<const SOCKADDR_IN*>(address)->sin_addr);
        return {value, value + 4};
    }
    if (address->sa_family == AF_INET6) {
        const auto* value = reinterpret_cast<const SOCKADDR_IN6*>(address)->sin6_addr.u.Byte;
        return {value, value + 16};
    }
    return {};
}

HostAddress hostAddress(const Windows::Networking::HostName& host) {
    if (!host) return {};
    const auto canonical = std::wstring(host.CanonicalName());
    const auto unscoped = canonical.substr(0, canonical.find(L'%'));
    SOCKADDR_IN ipv4{};
    ipv4.sin_family = AF_INET;
    if (InetPtonW(AF_INET, unscoped.c_str(), &ipv4.sin_addr) == 1)
        return {sockaddrBytes(reinterpret_cast<SOCKADDR*>(&ipv4))};
    SOCKADDR_IN6 ipv6{};
    ipv6.sin6_family = AF_INET6;
    if (InetPtonW(AF_INET6, unscoped.c_str(), &ipv6.sin6_addr) != 1) return {};
    HostAddress result{sockaddrBytes(reinterpret_cast<SOCKADDR*>(&ipv6))};
    for (const auto& text : {std::wstring(host.RawName()), canonical}) {
        const auto percent = text.find(L'%');
        if (percent == std::wstring::npos) continue;
        const auto zone = text.substr(percent + 1);
        if (zone.empty() || zone.size() > 10 || !std::ranges::all_of(zone, [](auto c) { return c >= L'0' && c <= L'9'; })) {
            result.invalidScope = true;
            continue;
        }
        const auto index = std::stoull(zone);
        if (!index || index > UINT32_MAX || (result.scope && result.scope != index)) result.invalidScope = true;
        else result.scope = static_cast<NET_IFINDEX>(index);
    }
    return result;
}

std::vector<InterfaceAddress> interfaceAddresses() {
    ULONG size = 16384;
    Bytes storage(size);
    for (int attempt = 0; attempt < 3; ++attempt) {
        auto* adapters = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(storage.data());
        const auto status = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
                                                GAA_FLAG_SKIP_DNS_SERVER, nullptr, adapters, &size);
        if (status == ERROR_BUFFER_OVERFLOW) { storage.resize(size); continue; }
        if (status != NO_ERROR) throw osError(status);
        std::vector<InterfaceAddress> result;
        for (auto* adapter = adapters; adapter; adapter = adapter->Next) {
            if (adapter->OperStatus != IfOperStatusUp || adapter->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
            for (auto* entry = adapter->FirstUnicastAddress; entry; entry = entry->Next) {
                if (entry->DadState != IpDadStatePreferred) continue;
                auto ip = sockaddrBytes(entry->Address.lpSockaddr);
                if (ip.empty() || (ip.size() == 4 && (ip[0] == 0 || ip[0] == 127 ||
                    (ip[0] == 169 && ip[1] == 254))) || std::ranges::all_of(ip, [](auto b) { return b == 0; })) continue;
                const auto index = ip.size() == 4 ? adapter->IfIndex : adapter->Ipv6IfIndex;
                if (index) result.push_back({adapter->Luid, index, std::move(ip),
                                            entry->PrefixOrigin == IpPrefixOriginDhcp, entry->LeaseLifetime});
            }
        }
        return result;
    }
    throw Error{Interface};
}

bool followsAdapter(NET_IFINDEX higher, NET_IFINDEX physical) {
    if (higher == physical) return true;
    PMIB_IFSTACK_TABLE table = nullptr;
    if (GetIfStackTable(&table) != NO_ERROR) return false;
    std::unique_ptr<MIB_IFSTACK_TABLE, decltype(&FreeMibTable)> cleanup(table, FreeMibTable);
    std::set<NET_IFINDEX> visited;
    std::deque<NET_IFINDEX> pending{higher};
    while (!pending.empty()) {
        auto current = pending.front();
        pending.pop_front();
        if (current == physical) return true;
        if (!visited.insert(current).second) continue;
        for (ULONG i = 0; i < table->NumEntries; ++i) {
            const auto& link = table->Table[i];
            if (link.HigherLayerInterfaceIndex == current && link.LowerLayerInterfaceIndex)
                pending.push_back(link.LowerLayerInterfaceIndex);
        }
    }
    return false;
}

std::optional<Bytes> interfaceGuid(const NET_LUID& luid) {
    GUID guid{};
    if (ConvertInterfaceLuidToGuid(&luid, &guid) != NO_ERROR) return {};
    return wireGuid(guid);
}

std::wstring networkDeviceId(const GUID& guid) {
    std::array<wchar_t, 39> text{};
    if (!StringFromGUID2(guid, text.data(), static_cast<int>(text.size()))) return {};
    std::wstring path = LR"(SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}\)";
    path.append(text.data()).append(LR"(\Connection)");
    std::array<wchar_t, 512> device{};
    DWORD bytes = sizeof(device);
    if (RegGetValueW(HKEY_LOCAL_MACHINE, path.c_str(), L"PnPInstanceId", RRF_RT_REG_SZ,
                     nullptr, device.data(), &bytes) != ERROR_SUCCESS) return {};
    return device.data();
}

Fields endpoints(const InterfaceAddress& address) {
    return endpointFields(address, interfaceGuid);
}

std::wstring xml(std::string_view ascii) {
    std::wstring result;
    for (auto c : ascii) {
        switch (c) {
            case '&': result += L"&amp;"; break;
            case '<': result += L"&lt;"; break;
            case '>': result += L"&gt;"; break;
            case '"': result += L"&quot;"; break;
            case '\'': result += L"&apos;"; break;
            default: result.push_back(static_cast<wchar_t>(c)); break;
        }
    }
    return result;
}

std::wstring temporaryProfile(const Intent& intent, const Bytes& password) {
    return L"<WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\"><name>" + intent.target +
        L"</name><SSIDConfig><SSID><hex>" + intent.identity +
        L"</hex></SSID></SSIDConfig><connectionType>ESS</connectionType><connectionMode>manual</connectionMode>"
        L"<MSM><security><authEncryption><authentication>WPA2PSK</authentication><encryption>AES</encryption>"
        L"<useOneX>false</useOneX></authEncryption><sharedKey><keyType>passPhrase</keyType>"
        L"<protected>false</protected><keyMaterial>" +
        xml(std::string_view(reinterpret_cast<const char*>(password.data()), password.size())) +
        L"</keyMaterial></sharedKey></security></MSM></WLANProfile>";
}

struct PlatformInbox {
    std::mutex mutex;
    std::deque<WiFiDirectConnectionRequest> requests;
    bool closed = false;
};

class WindowsPlatform final : public Platform {
public:
    explicit WindowsPlatform(const Adapter& adapter)
        : guid_(nativeGuid(adapter)), key_(hex(adapter)), sid_(userSid()), lock_(key_, sid_), journal_(key_, sid_) {
        DWORD negotiated = 0;
        const auto wlanStatus = WlanOpenHandle(2, nullptr, &negotiated, &wlan_.value);
        if (wlanStatus != ERROR_SUCCESS) throw osError(wlanStatus);
        PWLAN_INTERFACE_INFO_LIST list = nullptr;
        const auto status = WlanEnumInterfaces(wlan_.value, nullptr, &list);
        WlanData<WLAN_INTERFACE_INFO_LIST> freeList(list, WlanFreeMemory);
        if (status != ERROR_SUCCESS) throw osError(status);
        bool matched = false;
        for (DWORD i = 0; i < list->dwNumberOfItems; ++i)
            matched = matched || IsEqualGUID(list->InterfaceInfo[i].InterfaceGuid, guid_);
        if (!matched || ConvertInterfaceGuidToLuid(&guid_, &luid_) != NO_ERROR ||
            ConvertInterfaceLuidToIndex(&luid_, &index_) != NO_ERROR) throw Error{Interface};
        MIB_IF_ROW2 physical{};
        physical.InterfaceLuid = luid_;
        if (GetIfEntry2(&physical) != NO_ERROR || !physical.InterfaceAndOperStatusFlags.HardwareInterface)
            throw Error{Interface};
        deviceId_ = networkDeviceId(guid_);
    }

    uint32_t capabilities() override {
        uint32_t options = 1;
        HANDLE direct = nullptr;
        DWORD negotiated = 0;
        if (WFDOpenHandle(WFD_API_VERSION, &negotiated, &direct) == ERROR_SUCCESS) {
            WFDCloseHandle(direct);
            options |= 2 | 4;
        }
        return options;
    }

    void recover() override {
        release();
        // Older versions journaled a GC pairing intent before Windows created the
        // association. That record cannot prove ownership of any current pairing.
        recoverPending(journal_, [this](auto record) { restoreSta(record); }, [](const Intent&) {});
    }

    Fields start(const Frame& request, Operation& operation) override {
        if (number(request.fields.at(Consent)) != 1) throw Error{Approval};
        try {
            auto fields = request.kind == JoinSta ? joinSta(request, operation) :
                request.kind == StartAp ? startAp(operation) : joinGc(request, operation);
            activeKind_ = request.kind;
            return fields;
        } catch (const hresult_error& error) {
            const auto hr = static_cast<uint32_t>(error.code().value);
            throw Error{hr == E_ACCESSDENIED ? Denied : Internal, 2, hr};
        }
    }

    void scan(Operation& operation) override {
        for (const auto& [id, device] : scanGc(operation)) {
            const auto encoded = to_string(hstring(id));
            Bytes endpoint(encoded.begin(), encoded.end());
            if (!validRequestField(Aep, endpoint)) continue;
            const auto displayName = to_string(device.Name());
            Bytes name(displayName.begin(), displayName.end());
            Fields fields{{Aep, std::move(endpoint)}};
            if (!name.empty() && name.size() <= 1024 && validUtf8(name))
                fields.emplace(Name, std::move(name));
            operation.found(std::move(fields));
        }
    }

private:
    static std::map<std::wstring, DeviceInformation> scanGc(
        Operation& operation, const std::wstring& target = {}) {
        auto watcher = DeviceInformation::CreateWatcher(
            WiFiDirectDevice::GetDeviceSelector(WiFiDirectDeviceSelectorType::AssociationEndpoint), nullptr,
            DeviceInformationKind::AssociationEndpoint);
        struct ScanInbox {
            std::mutex mutex;
            std::map<std::wstring, DeviceInformation> devices;
            bool stopped = false;
        };
        auto inbox = std::make_shared<ScanInbox>();
        const auto added = watcher.Added(auto_revoke, [inbox, target](auto const&, DeviceInformation const& value) {
            std::lock_guard lock(inbox->mutex);
            if (!target.empty() && value.Id() != hstring(target)) return;
            if (inbox->devices.size() < 60)
                inbox->devices.insert_or_assign(std::wstring(value.Id()), value);
        });
        const auto updated = watcher.Updated(auto_revoke, [inbox](auto const&, DeviceInformationUpdate const& value) {
            std::lock_guard lock(inbox->mutex);
            if (auto it = inbox->devices.find(std::wstring(value.Id())); it != inbox->devices.end())
                it->second.Update(value);
        });
        const auto removed = watcher.Removed(auto_revoke, [inbox](auto const&, DeviceInformationUpdate const& value) {
            std::lock_guard lock(inbox->mutex);
            inbox->devices.erase(std::wstring(value.Id()));
        });
        const auto stopped = watcher.Stopped(auto_revoke, [inbox](auto const&, auto const&) {
            std::lock_guard lock(inbox->mutex);
            inbox->stopped = true;
        });
        const auto stop = [&] {
            const auto status = watcher.Status();
            if (status == DeviceWatcherStatus::Started || status == DeviceWatcherStatus::EnumerationCompleted)
                watcher.Stop();
        };
        watcher.Start();
        // EnumerationCompleted signals the initial snapshot. Radio discovery can
        // deliver additional Added events while the watcher is running.
        const auto scanLimit = target.empty() ? 8s : 12s;
        const auto scanEnd = std::min(Clock::now() + scanLimit, operation.deadline() - 150ms);
        std::map<std::wstring, DeviceInformation> found;
        try {
            for (;;) {
                operation.checkpoint();
                bool done = false;
                {
                    std::lock_guard lock(inbox->mutex);
                    if (inbox->stopped) throw Error{Unreachable};
                    done = Clock::now() >= scanEnd || (!target.empty() && !inbox->devices.empty());
                    if (done) found.swap(inbox->devices);
                }
                if (done) break;
                std::this_thread::sleep_for(20ms);
            }
        } catch (...) {
            try { stop(); } catch (...) {}
            throw;
        }
        stop();
        return found;
    }

public:
    void refresh() override {
        if (activeKind_ == JoinSta &&
            (!intent_ || !isTemporaryTarget(*intent_) || !addressPresent())) throw Error{GroupLost};
        if (activeKind_ == StartAp) {
            if (!publisher_ || publisher_.Status() != WiFiDirectAdvertisementPublisherStatus::Started ||
                !addressPresent() || !uplinkUnchanged()) throw Error{GroupLost};
            serviceClients();
        }
        if (activeKind_ == JoinGc &&
            (!device_ || device_.ConnectionStatus() != WiFiDirectConnectionStatus::Connected ||
             !addressPresent() || !uplinkUnchanged())) throw Error{GroupLost};
    }

    void release() override {
        activeKind_.reset();
        address_.reset();
        originalUplink_.reset();
        if (inbox_) {
            std::lock_guard lock(inbox_->mutex);
            inbox_->closed = true;
        }
        if (listener_) listener_.ConnectionRequested(requestToken_);
        listener_ = nullptr;
        if (publisher_) {
            publisher_.StatusChanged(publisherToken_);
            publisher_.Stop();
        }
        publisher_ = nullptr;
        inbox_.reset();
        if (clients_) {
            clients_->close([](const auto& operation) { operation.Cancel(); });
            clients_.reset();
        }
        if (auto device = std::exchange(device_, WiFiDirectDevice{nullptr})) device.Close();
        if (pendingPair_) {
            const auto deadline = Clock::now() + cleanupBudget;
            quiescePairing([&] { return pendingPair_.Status() == AsyncStatus::Started; },
                [&] { pendingPair_.Cancel(); }, [&] {
                    std::this_thread::sleep_for(20ms);
                    return Clock::now() < deadline;
                });
            pendingPair_ = nullptr;
        }
        if (intent_) {
            restoreSta(*intent_);
            journal_.clear();
            intent_.reset();
        }
    }

private:
    WlanData<WLAN_CONNECTION_ATTRIBUTES> currentSta(bool strict = false) {
        DWORD size = 0;
        PVOID data = nullptr;
        const auto code = WlanQueryInterface(wlan_.value, &guid_, wlan_intf_opcode_current_connection,
                                            nullptr, &size, &data, nullptr);
        if (code == ERROR_INVALID_STATE || code == ERROR_NOT_FOUND)
            return WlanData<WLAN_CONNECTION_ATTRIBUTES>{nullptr, WlanFreeMemory};
        if (strict && code != ERROR_SUCCESS) throw osError(code);
        return WlanData<WLAN_CONNECTION_ATTRIBUTES>{static_cast<WLAN_CONNECTION_ATTRIBUTES*>(data), WlanFreeMemory};
    }

    bool savedProfile(const std::wstring& name) {
        DWORD flags = 0, access = 0;
        LPWSTR profile = nullptr;
        const auto status = WlanGetProfile(wlan_.value, &guid_, name.c_str(), nullptr, &profile, &flags, &access);
        WlanData<wchar_t> freeProfile(profile, WlanFreeMemory);
        return status == ERROR_SUCCESS;
    }

    bool isTemporaryTarget(const Intent& intent) {
        const auto now = currentSta(true);
        if (!now || now->isState != wlan_interface_state_connected) return false;
        const auto& ssid = now->wlanAssociationAttributes.dot11Ssid;
        return now->wlanConnectionMode == wlan_connection_mode_temporary_profile &&
            intent.target == now->strProfileName && hex(std::span(ssid.ucSSID, ssid.uSSIDLength)) == intent.identity;
    }

    void recordPhase(Intent& intent, Phase phase) {
        if (intent.phase == phase) return;
        auto updated = intent;
        updated.phase = phase;
        journal_.write(updated);
        intent.phase = phase;
    }

    void stopNotification() {
        if (!notification_) return;
        const auto status = WlanRegisterNotification(wlan_.value, WLAN_NOTIFICATION_SOURCE_NONE, TRUE,
                                                      nullptr, nullptr, nullptr, nullptr);
        if (status != ERROR_SUCCESS) throw osError(status);
        notification_.reset();
    }

    void restoreSta(Intent& intent) {
        const auto selectionDeadline = Clock::now() + cleanupBudget;
        restoreStaIntent(intent, [&] {
            // A failed completion can arrive while recovery is waiting on the original uplink.
            if (notification_ && intent.target == notification_->profile && intent.phase == Phase::Submitted) {
                const auto reason = notification_->read();
                if (reason && *reason != WLAN_REASON_CODE_SUCCESS)
                    recordPhase(intent, Phase::Rejected);
            }
            return assessStaConnection(intent);
        }, [this](const auto& profile) {
            return savedProfile(profile);
        }, [&](StaRecovery decision) {
            dispatchRestore(intent, decision);
        }, [&] {
            std::this_thread::sleep_for(50ms);
            return Clock::now() < selectionDeadline;
        });
        stopNotification();
    }

    void dispatchRestore(Intent& intent, StaRecovery decision) {
        // Persist the observed ownership before attempting a switch. A restart that sees the original
        // connection after this point does not resubmit the restore.
        recordPhase(intent, Phase::Restoring);
        const auto current = assessStaConnection(intent);
        if (current != StaConnection::Owned) {
            if (staRecovery(intent.phase, current, intent.previous, false) == StaRecovery::NoChange) return;
            throw Error{Busy};
        }
        if (decision == StaRecovery::Disconnect) {
            const auto status = WlanDisconnect(wlan_.value, &guid_, nullptr);
            if (status != ERROR_SUCCESS) throw osError(status);
        } else {
            WLAN_CONNECTION_PARAMETERS restore{};
            restore.wlanConnectionMode = wlan_connection_mode_profile;
            restore.strProfile = intent.previous.c_str();
            restore.dot11BssType = dot11_BSS_type_any;
            const auto status = WlanConnect(wlan_.value, &guid_, &restore, nullptr);
            if (status != ERROR_SUCCESS) throw osError(status);
        }
        const auto deadline = Clock::now() + cleanupBudget;
        while (Clock::now() < deadline) {
            const auto observed = assessStaConnection(intent);
            if (observed == StaConnection::Original || observed == StaConnection::Other ||
                (observed == StaConnection::Disconnected && intent.previous.empty())) return;
            std::this_thread::sleep_for(50ms);
        }
        throw Error{Timeout};
    }

    StaConnection assessStaConnection(const Intent& intent) {
        DWORD stateSize = 0;
        PVOID stateData = nullptr;
        const auto stateStatus = WlanQueryInterface(wlan_.value, &guid_, wlan_intf_opcode_interface_state,
                                                  nullptr, &stateSize, &stateData, nullptr);
        WlanData<WLAN_INTERFACE_STATE> state(static_cast<WLAN_INTERFACE_STATE*>(stateData), WlanFreeMemory);
        if (stateStatus != NO_ERROR || stateSize < sizeof(WLAN_INTERFACE_STATE) || !state)
            throw osError(stateStatus == NO_ERROR ? ERROR_INVALID_DATA : stateStatus);
        if (*state == wlan_interface_state_disconnected) return StaConnection::Disconnected;
        if (*state != wlan_interface_state_connected) return StaConnection::Unknown;
        const auto now = currentSta(true);
        if (!now || now->isState != wlan_interface_state_connected) return StaConnection::Unknown;
        if (intent.target == now->strProfileName)
            return isTemporaryTarget(intent) ? StaConnection::Owned : StaConnection::Unknown;
        if (intent.previous == now->strProfileName) return StaConnection::Original;
        return StaConnection::Other;
    }

    Fields joinSta(const Frame& request, Operation& operation) {
        const auto before = currentSta(true);
        const auto originalAddresses = interfaceAddresses();
        const std::wstring previous = before ? before->strProfileName : L"";
        if (before && (before->isState != wlan_interface_state_connected ||
            previous.empty() || !savedProfile(previous))) throw Error{Approval};
        const auto unique = nonce();
        Intent intent{IntentType::Sta, unique, previous, L"BetterHv-" + unique, hex(request.fields.at(Ssid)),
                      Phase::Prepared};
        operation.checkpoint();
        journal_.write(intent);
        intent_ = intent;
        notification_ = std::make_unique<ConnectNotification>(guid_, intent.target);
        const DWORD subscribed = WlanRegisterNotification(wlan_.value, WLAN_NOTIFICATION_SOURCE_ACM, FALSE,
            ConnectNotification::callback, notification_.get(), nullptr, nullptr);
        if (subscribed != ERROR_SUCCESS) throw osError(subscribed);
        operation.checkpoint();
        return joinStaIntent([&] { operation.checkpoint(); }, [&](Phase phase) { recordPhase(*intent_, phase); },
            [&] {
                auto profile = temporaryProfile(intent, request.fields.at(Pass));
                WLAN_CONNECTION_PARAMETERS connection{};
                connection.wlanConnectionMode = wlan_connection_mode_temporary_profile;
                connection.strProfile = profile.c_str();
                connection.dot11BssType = dot11_BSS_type_infrastructure;
                const auto status = WlanConnect(wlan_.value, &guid_, &connection, nullptr);
                SecureZeroMemory(profile.data(), profile.size() * sizeof(wchar_t));
                if (status != ERROR_SUCCESS) {
                    recordPhase(*intent_, Phase::Rejected);
                    throw osError(status);
                }
            }, [&] { return notification_->read(); }, [&]() -> std::optional<Fields> {
                if (!isTemporaryTarget(intent)) return {};
                recordPhase(*intent_, Phase::Owned);
                for (auto& address : interfaceAddresses()) {
                    const auto unchanged = std::ranges::any_of(originalAddresses, [&](const auto& original) {
                        return original.luid.Value == address.luid.Value && original.ip == address.ip &&
                            address.leaseLifetime <= original.leaseLifetime;
                    });
                    if (address.luid.Value == luid_.Value && address.ip.size() == 4 &&
                        address.fromDhcp && address.leaseLifetime && !unchanged) {
                        address_ = address;
                        return endpoints(address);
                    }
                }
                return {};
            }, [] { std::this_thread::sleep_for(60ms); });
    }

    Fields startAp(Operation& operation) {
        if (const auto current = currentSta(true)) originalUplink_ = *current;
        const auto existing = interfaceAddresses();
        auto id = nonce();
        const auto ssid = L"DIRECT-BH-" + id.substr(0, 16);
        const auto pass = nonce();
        inbox_ = std::make_shared<PlatformInbox>();
        clients_.emplace();
        listener_ = WiFiDirectConnectionListener();
        requestToken_ = listener_.ConnectionRequested([inbox = inbox_](auto const&, auto const& args) {
            auto request = args.GetConnectionRequest();
            std::lock_guard guard(inbox->mutex);
            if (!inbox->closed && inbox->requests.size() < 16) inbox->requests.push_back(request);
        });
        publisher_ = WiFiDirectAdvertisementPublisher();
        publisherToken_ = publisher_.StatusChanged([](auto const&, auto const&) {});
        const auto ad = publisher_.Advertisement();
        ad.IsAutonomousGroupOwnerEnabled(true);
        ad.LegacySettings().IsEnabled(true);
        ad.LegacySettings().Ssid(ssid);
        Windows::Security::Credentials::PasswordCredential credential;
        credential.Password(pass);
        ad.LegacySettings().Passphrase(credential);
        operation.checkpoint();
        publisher_.Start();
        for (;;) {
            operation.checkpoint();
            const auto state = publisher_.Status();
            if (state == WiFiDirectAdvertisementPublisherStatus::Aborted) throw Error{Busy};
            if (state == WiFiDirectAdvertisementPublisherStatus::Started) {
                serviceClients();
                auto addresses = interfaceAddresses();
                std::optional<InterfaceAddress> selected;
                for (auto& address : addresses) {
                    if (address.ip.size() != 4 || address.luid.Value == luid_.Value ||
                        !followsGroupAdapter(address)) continue;
                    if (std::ranges::any_of(existing, [&](const auto& old) {
                        return old.luid.Value == address.luid.Value && old.ip == address.ip;
                    })) continue;
                    if (selected) throw Error{Endpoint};
                    selected = address;
                }
                if (selected) {
                    if (!uplinkUnchanged()) throw Error{GroupLost};
                    address_ = selected;
                    auto fields = endpoints(*selected);
                    const auto encodedSsid = to_string(ssid);
                    const auto encodedPass = to_string(pass);
                    fields.emplace(Ssid, Bytes(encodedSsid.begin(), encodedSsid.end()));
                    fields.emplace(Pass, Bytes(encodedPass.begin(), encodedPass.end()));
                    return fields;
                }
            }
            std::this_thread::sleep_for(50ms);
        }
    }

    void serviceClients() {
        std::deque<WiFiDirectConnectionRequest> requests;
        {
            std::lock_guard guard(inbox_->mutex);
            requests.swap(inbox_->requests);
        }
        clients_->service(std::move(requests), [](const auto& request)
                -> std::optional<IAsyncOperation<WiFiDirectDevice>> {
            try { return WiFiDirectDevice::FromIdAsync(request.DeviceInformation().Id()); }
            catch (const hresult_error&) { return {}; }
        }, [](const auto& operation) -> std::optional<WiFiDirectDevice> {
            try {
                const auto status = operation.Status();
                if (status == AsyncStatus::Started) return std::nullopt;
                if (status == AsyncStatus::Completed) return operation.GetResults();
            } catch (const hresult_error&) {}
            return WiFiDirectDevice{nullptr};
        }, [](const auto& device) {
            return std::wstring(device.DeviceId());
        }, [](const auto& device) {
            return device.ConnectionStatus() == WiFiDirectConnectionStatus::Disconnected;
        });
    }

    Fields joinGc(const Frame& request, Operation& operation) {
        const auto& aep = request.fields.at(Aep);
        const auto target = to_hstring(std::string_view(reinterpret_cast<const char*>(aep.data()), aep.size()));
        if (const auto current = currentSta(true)) originalUplink_ = *current;
        auto discovered = scanGc(operation, std::wstring(target));
        if (discovered.empty()) throw Error{Endpoint};
        const auto& selected = discovered.begin()->second;
        const WiFiDirectConnectionParameters parameters;
        parameters.GroupOwnerIntent(0);
        parameters.PreferredPairingProcedure(WiFiDirectPairingProcedure::Invitation);
        operation.checkpoint();
        if (!uplinkUnchanged()) throw Error{GroupLost};
        const auto alreadyPaired = selected.Pairing().IsPaired();
        if (!alreadyPaired) {
            if (!selected.Pairing().CanPair()) throw Error{Approval};
            if (request.fields.contains(SystemPairing)) {
                pendingPair_ = selected.Pairing().PairAsync(DevicePairingProtectionLevel::Default, parameters);
                const auto status = await(pendingPair_, &operation).Status();
                pendingPair_ = nullptr;
                if (status == DevicePairingResultStatus::Failed) {
                    parameters.PreferenceOrderedConfigurationMethods().Append(WiFiDirectConfigurationMethod::PushButton);
                    pairGc(selected, operation, aep, parameters, true);
                } else {
                    checkPairResult(status);
                }
            } else {
                pairGc(selected, operation, aep, parameters);
            }
        }
        device_ = await(WiFiDirectDevice::FromIdAsync(target, parameters), &operation);
        if (!device_ && alreadyPaired) {
            // A newly recreated group can advertise before the saved association can reconnect.
            const auto ready = Clock::now() + 1s;
            while (Clock::now() < ready) {
                operation.checkpoint();
                std::this_thread::sleep_for(50ms);
            }
            if (!uplinkUnchanged()) throw Error{GroupLost};
            auto refreshed = scanGc(operation, std::wstring(target));
            if (!refreshed.empty() && refreshed.begin()->second.Pairing().IsPaired())
                device_ = await(WiFiDirectDevice::FromIdAsync(target, parameters), &operation);
        }
        if (!device_) throw Error{Unreachable};
        const auto ipv6Ready = Clock::now() + 5s;
        const auto endpointDeadline = std::min(Clock::now() + 12s, operation.deadline() - 150ms);
        while (true) {
            operation.checkpoint();
            const auto candidates = interfaceAddresses();
            const auto pairs = device_.GetConnectionEndpointPairs();
            GcEndpointSelector<InterfaceAddress> selector;
            for (const auto& pair : pairs) {
                const auto localHost = pair.LocalHostName();
                const auto local = hostAddress(localHost);
                const auto remote = hostAddress(pair.RemoteHostName());
                const auto information = localHost ? localHost.IPInformation() : nullptr;
                const auto adapter = information ? information.NetworkAdapter() : nullptr;
                const auto adapterGuid = adapter ? std::optional{wireGuid(adapter.NetworkAdapterId())} : std::nullopt;
                selector.consider(candidates, local, remote, [&](const auto& candidate) {
                    return followsGroupAdapter(candidate);
                }, adapterGuid, interfaceGuid);
            }
            const auto now = Clock::now();
            if (auto selected = selector.result(now >= endpointDeadline, now >= ipv6Ready)) {
                if (!uplinkUnchanged()) throw Error{GroupLost};
                address_ = selected->local;
                auto fields = endpoints(selected->local);
                fields.emplace(Remote, std::move(selected->remote));
                return fields;
            }
            std::this_thread::sleep_for(50ms);
        }
    }

    bool uplinkUnchanged() {
        const auto current = currentSta(true);
        if (!originalUplink_ || !current) return !originalUplink_ && !current;
        const auto& expected = originalUplink_->wlanAssociationAttributes;
        const auto& actual = current->wlanAssociationAttributes;
        return originalUplink_->isState == current->isState &&
            originalUplink_->wlanConnectionMode == current->wlanConnectionMode &&
            std::wstring_view(originalUplink_->strProfileName) == current->strProfileName &&
            expected.dot11Ssid.uSSIDLength == actual.dot11Ssid.uSSIDLength &&
            std::equal(expected.dot11Ssid.ucSSID,
                       expected.dot11Ssid.ucSSID + expected.dot11Ssid.uSSIDLength, actual.dot11Ssid.ucSSID) &&
            std::ranges::equal(expected.dot11Bssid, actual.dot11Bssid);
    }

    static bool checkPairResult(DevicePairingResultStatus status) {
        if (status != DevicePairingResultStatus::Paired && status != DevicePairingResultStatus::AlreadyPaired)
            throw Error{Auth, 4, static_cast<uint32_t>(status)};
        return true;
    }

    void pairGc(const DeviceInformation& selected, Operation& operation, const Bytes& aep,
                const WiFiDirectConnectionParameters& parameters, bool systemConfirm = false) {
        const auto pairing = selected.Pairing().Custom();
        auto inbox = std::make_shared<PairingInbox<DevicePairingRequestedEventArgs, Deferral>>();
        auto token = pairing.PairingRequested(auto_revoke, [inbox](auto const&, DevicePairingRequestedEventArgs args) {
            auto deferral = args.GetDeferral();
            inbox->publish(std::move(args), std::move(deferral));
        });
        try {
            operation.checkpoint();
            const auto kinds = systemConfirm ?
                WiFiDirectConnectionParameters::GetDevicePairingKinds(WiFiDirectConfigurationMethod::PushButton) &
                    DevicePairingKinds::ConfirmOnly :
                DevicePairingKinds::ConfirmOnly | DevicePairingKinds::DisplayPin | DevicePairingKinds::ProvidePin;
            if (kinds == DevicePairingKinds::None) throw Error{Unsupported};
            pendingPair_ = pairing.PairAsync(kinds, DevicePairingProtectionLevel::Default, parameters);
        } catch (...) {
            inbox->close();
            throw;
        }
        const auto result = pendingPair_;
        finishPairing(*inbox, operation, [&] { return result.Status() == AsyncStatus::Started; },
            [&] { return checkPairResult(result.GetResults().Status()); },
            [&] { result.Cancel(); }, [&](const auto& args) {
                if (systemConfirm && args.PairingKind() == DevicePairingKinds::ConfirmOnly) {
                    // Windows still presents the required desktop consent dialog.
                    args.Accept();
                } else {
                    replyToPairing(operation, aep, args);
                }
            }, [] { std::this_thread::sleep_for(20ms); });
        token.revoke();
        pendingPair_ = nullptr;
    }

    bool followsGroupAdapter(const InterfaceAddress& candidate) const {
        if (followsAdapter(candidate.index, index_)) return true;
        // Some WLAN drivers expose separate NDIS ports on a single PCI device without
        // an IF stack edge from the Wi-Fi Direct port to the infrastructure port.
        if (deviceId_.empty()) return false;
        MIB_IF_ROW2 row{};
        row.InterfaceLuid = candidate.luid;
        if (GetIfEntry2(&row) != NO_ERROR || row.Type != IF_TYPE_IEEE80211) return false;
        const auto candidateDevice = networkDeviceId(row.InterfaceGuid);
        return !candidateDevice.empty() && CompareStringOrdinal(deviceId_.c_str(), -1,
            candidateDevice.c_str(), -1, TRUE) == CSTR_EQUAL;
    }

    static void replyToPairing(Operation& operation, const Bytes& aep, const DevicePairingRequestedEventArgs& args) {
        const auto kind = args.PairingKind();
        const auto code = kind == DevicePairingKinds::ConfirmOnly ? 1 :
            kind == DevicePairingKinds::DisplayPin ? 2 : kind == DevicePairingKinds::ProvidePin ? 3 : 0;
        if (!code) throw Error{Unsupported};
        Fields fields{{Aep, aep}, {PairKind, scalar(code, 1)}};
        if (code == 2) {
            const auto pin = to_string(args.Pin());
            fields.emplace(Pin, Bytes(pin.begin(), pin.end()));
        }
        auto answer = operation.pair(std::move(fields));
        if (number(answer.fields.at(Consent)) != 1) throw Error{Denied};
        if (code == 3) {
            auto& pin = answer.fields.at(Pin);
            const auto value = to_hstring(std::string_view(reinterpret_cast<const char*>(pin.data()), pin.size()));
            SecureZeroMemory(pin.data(), pin.size());
            args.Accept(value);
        } else args.Accept();
    }

    bool addressPresent() {
        return address_ && std::ranges::any_of(interfaceAddresses(), [&](const auto& state) {
            return state.luid.Value == address_->luid.Value && state.ip == address_->ip;
        });
    }

    GUID guid_{};
    std::wstring deviceId_;
    std::wstring key_;
    std::wstring sid_;
    AdapterLock lock_;
    Journal journal_;
    std::unique_ptr<ConnectNotification> notification_;
    Wlan wlan_;
    NET_LUID luid_{};
    NET_IFINDEX index_{};
    std::optional<Kind> activeKind_;
    std::optional<Intent> intent_;
    std::optional<InterfaceAddress> address_;
    std::optional<WLAN_CONNECTION_ATTRIBUTES> originalUplink_;
    std::shared_ptr<PlatformInbox> inbox_;
    WiFiDirectAdvertisementPublisher publisher_{nullptr};
    WiFiDirectConnectionListener listener_{nullptr};
    event_token publisherToken_{};
    event_token requestToken_{};
    WiFiDirectDevice device_{nullptr};
    IAsyncOperation<DevicePairingResult> pendingPair_{nullptr};
    std::optional<ApAssociations<WiFiDirectConnectionRequest, IAsyncOperation<WiFiDirectDevice>, WiFiDirectDevice>>
        clients_;
};
}

std::unique_ptr<Platform> openPlatform(const Adapter& adapter) {
    return std::make_unique<WindowsPlatform>(adapter);
}

#ifdef PT_WFD_TEST_JOURNAL
void verifyJournal() {
    const auto sid = userSid();
    const auto key = nonce();
    Journal first(key, sid);
    Intent intent{IntentType::Sta, nonce(), L"saved-profile", L"temporary-name", L"444952454354",
                  Phase::Prepared};
    first.write(intent);
    auto latest = intent;
    latest.phase = Phase::Submitted;
    try {
        first.write(latest, [] { throw Error{Cancelled}; });
        throw Error{Internal};
    } catch (const Error& error) {
        if (error.status != Cancelled) throw;
    }
    Journal reopened(key, sid);
    const auto before = reopened.read();
    if (!before || before->phase != Phase::Prepared || before->operation != intent.operation) throw Error{Internal};
    reopened.write(latest);
    const auto after = Journal(key, sid).read();
    if (!after || after->phase != Phase::Submitted || after->previous != L"saved-profile") throw Error{Internal};
    Intent gc{IntentType::Gc, nonce(), {}, L"authorized-AEP", {}};
    reopened.write(gc);
    const auto loaded = Journal(key, sid).read();
    if (!loaded || loaded->type != IntentType::Gc || loaded->target != gc.target) throw Error{Internal};
    // Verify the actual bytes rather than searching an XML/password-free serialization in a fake store.
    auto persisted = [](const Journal& journal) {
        Handle input{CreateFileW(journal.file().c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr)};
        std::array<wchar_t, 4096> bytes{};
        DWORD used = 0;
        if (!ReadFile(input.value, bytes.data(), sizeof(bytes), &used, nullptr)) throw Error{Internal};
        return std::wstring(bytes.data(), used / sizeof(wchar_t));
    };
    const auto gcBytes = persisted(reopened);
    reopened.write(latest);
    const auto staBytes = persisted(reopened);
    for (const auto& bytes : {gcBytes, staBytes}) {
        for (const auto* forbidden : {L"test-wireless-passphrase", L"872346", L"<WLANProfile", L"<keyMaterial>"})
            if (bytes.find(forbidden) != std::wstring::npos) throw Error{Internal};
    }
    reopened.clear();
    if (Journal(key, sid).read()) throw Error{Internal};
}
#endif
}
