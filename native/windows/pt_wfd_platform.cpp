#include "pt_wfd_platform.hpp"
#include "pt_wfd_ap_clients.hpp"
#include "pt_wfd_discovery.hpp"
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
#include <winrt/Windows.Storage.Streams.h>
#include <deque>
#include <atomic>
#include <cstdio>
#include <filesystem>
#include <functional>
#include <iomanip>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <thread>
#include <tuple>
#include <utility>

namespace pt {
namespace {
using namespace std::chrono_literals;
using namespace winrt;
using namespace Windows::Devices::Enumeration;
using namespace Windows::Devices::WiFiDirect;
using namespace Windows::Foundation;
constexpr auto cleanupBudget = 5s;

struct PreserveOperation final : Operation {
    Operation& inner;
    std::function<void()> verify;
    PreserveOperation(Operation& operation, std::function<void()> check)
        : inner(operation), verify(std::move(check)) {}
    Clock::time_point deadline() const override { return inner.deadline(); }
    void checkpoint() override { inner.checkpoint(); verify(); }
    void found(Fields fields) override { inner.found(std::move(fields)); }
    Frame pair(Fields ceremony) override { checkpoint(); return inner.pair(std::move(ceremony)); }
    void progress(GcPhase phase) override { checkpoint(); inner.progress(phase); }
};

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

bool isHex(std::wstring_view value, size_t low, size_t high) {
    return value.size() >= low && value.size() <= high && value.size() % 2 == 0 &&
        std::ranges::all_of(value, [](wchar_t digit) { return (digit >= L'0' && digit <= L'9') ||
            (digit >= L'a' && digit <= L'f'); });
}

Bytes unhex(std::wstring_view value) {
    Bytes bytes;
    const auto nibble = [](wchar_t digit) { return digit <= L'9' ? digit - L'0' : digit - L'a' + 10; };
    for (size_t i = 0; i < value.size(); i += 2)
        bytes.push_back(static_cast<uint8_t>(nibble(value[i]) << 4 | nibble(value[i + 1])));
    return bytes;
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
            (schema != 1 && schema != 2) || adapter != adapter_ || phase != L"intent" || timestamp <= 0 ||
            (type != 1 && type != 2) || value.operation.size() != 32 || value.target.empty()) throw Error{Internal};
        value.type = static_cast<IntentType>(type);
        int state = static_cast<int>(Phase::Submitted);
        reader >> std::ws;
        const auto lastPhase = schema == 2 ? Phase::Relinquishing : Phase::Restoring;
        if (!reader.eof() && (!(reader >> state) || state < 0 || state > static_cast<int>(lastPhase)))
            throw Error{Internal};
        value.phase = static_cast<Phase>(state);
        if (schema == 2) {
            StrictStaIntent strict{};
            int changed = -1;
            if (!(reader >> strict.luid >> std::quoted(strict.previousSsid) >>
                    std::quoted(strict.previousFingerprint) >> changed) ||
                !strict.luid || changed < -1 || changed > 1 || value.type != IntentType::Sta ||
                !isHex(value.operation, 32, 32) || value.target != L"BetterHv-" + value.operation ||
                !isHex(value.identity, 18, 64) || !value.identity.starts_with(L"4449524543542d") ||
                value.previous.size() >= WLAN_MAX_NAME_LENGTH || value.previous.find(L'\0') != std::wstring::npos ||
                (value.previous.empty()
                    ? (!strict.previousSsid.empty() || !strict.previousFingerprint.empty() || changed != 0)
                    : (!isHex(strict.previousSsid, 2, 64) || !isHex(strict.previousFingerprint, 64, 64))))
                throw Error{Internal};
            reader >> std::ws;
            if (!reader.eof()) throw Error{Internal};
            if (changed != -1) strict.uplinkChanged = changed != 0;
            value.strict = std::move(strict);
        }
        return value;
    }

    void write(const Intent& value, void (*beforeReplace)() = nullptr) {
        const auto temporary = path_.wstring() + L"." + nonce() + L".tmp";
        std::wostringstream writer;
        writer << (value.strict ? 2 : 1) << L' ' << static_cast<int>(value.type) << L' '
               << std::chrono::system_clock::to_time_t(std::chrono::system_clock::now()) << L' '
               << std::quoted(adapter_) << L' ' << std::quoted(L"intent") << L' '
               << std::quoted(value.operation) << L' ' << std::quoted(value.previous) << L' '
               << std::quoted(value.target) << L' ' << std::quoted(value.identity) << L' '
               << static_cast<int>(value.phase);
        if (value.strict) {
            const auto& strict = *value.strict;
            const auto changed = strict.uplinkChanged ? static_cast<int>(*strict.uplinkChanged) : -1;
            writer << L' ' << strict.luid << L' ' << std::quoted(strict.previousSsid) << L' '
                   << std::quoted(strict.previousFingerprint) << L' ' << changed;
        }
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
    unsigned prefix;
    Address dhcpServer;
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

using DefaultRoutes = std::set<std::tuple<ADDRESS_FAMILY, ULONG64, Address, ULONG>>;

DefaultRoutes defaultRoutes() {
    PMIB_IPFORWARD_TABLE2 table = nullptr;
    const auto status = GetIpForwardTable2(AF_UNSPEC, &table);
    if (status != NO_ERROR) throw osError(status);
    std::unique_ptr<MIB_IPFORWARD_TABLE2, decltype(&FreeMibTable)> rows(table, FreeMibTable);
    DefaultRoutes defaults;
    for (ULONG index = 0; index < table->NumEntries; ++index) {
        const auto& route = table->Table[index];
        if (route.DestinationPrefix.PrefixLength == 0)
            defaults.emplace(route.NextHop.si_family, route.InterfaceLuid.Value,
                sockaddrBytes(reinterpret_cast<const SOCKADDR*>(&route.NextHop)), route.Metric);
    }
    return defaults;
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
                    entry->PrefixOrigin == IpPrefixOriginDhcp, entry->LeaseLifetime, entry->OnLinkPrefixLength,
                    sockaddrBytes(adapter->Dhcpv4Server.lpSockaddr)});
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
        uint32_t options = 1 | 8;
        HANDLE direct = nullptr;
        DWORD negotiated = 0;
        if (WFDOpenHandle(WFD_API_VERSION, &negotiated, &direct) == ERROR_SUCCESS) {
            WFDCloseHandle(direct);
            options |= 2 | 4;
        }
        return options;
    }

    void recover() override {
        if ((intent_ && intent_->strict) || (journal_.read().value_or(Intent{}).strict))
            throw staError(Approval, StaPendingJournal);
        release();
        // Older versions journaled a GC pairing intent before Windows created the
        // association. That record cannot prove ownership of any current pairing.
        recoverPending(journal_, [this](auto record) { restoreSta(record); }, [](const Intent&) {});
    }

    Fields staCheck(const Frame& request) override {
        staOutcome_.reset();
        staChanged_.reset();
        auto [intent, admission] = strictStaAdmission(request.fields.contains(StaAllowDisruption));
        return {{StaAssociation, scalar(static_cast<uint8_t>(admission), 1)}};
    }

    void recoverSta() override {
        staOutcome_.reset();
        staChanged_.reset();
        try {
            if (intent_) {
                if (!intent_->strict) throw staError(Approval, StaPendingJournal);
                release();
                return;
            }
            auto intent = journal_.read();
            if (!intent) return;
            if (!intent->strict) throw staError(Approval, StaPendingJournal);
            intent_ = std::move(intent);
            release();
        } catch (...) {
            if (!staOutcome_) staOutcome_ = StaOutcome::RecoveryPending;
            throw;
        }
    }

    Fields staStatus() const override {
        Fields result;
        if (staOutcome_) result.emplace(StaRecoveryOutcome, scalar(static_cast<uint8_t>(*staOutcome_), 1));
        if (staChanged_) result.emplace(StaUplinkChanged, scalar(*staChanged_, 1));
        return result;
    }

    void abortSta() override {
        if (strictStaStarted_) release();
    }

    Fields start(const Frame& request, Operation& operation) override {
        if (strictSta(request)) {
            staOutcome_.reset();
            staChanged_ = false;
            strictStaStarted_ = false;
        }
        if (number(request.fields.at(Consent)) != 1) throw Error{Approval};
        try {
            auto fields = request.kind == JoinSta ? (strictSta(request) ? joinStrictSta(request, operation) :
                joinSta(request, operation)) :
                request.kind == StartAp ? startAp(operation) : joinGc(request, operation);
            activeKind_ = request.kind;
            return fields;
        } catch (const hresult_error& error) {
            const auto hr = static_cast<uint32_t>(error.code().value);
            throw Error{hr == E_ACCESSDENIED ? Denied : Internal, 2, hr};
        }
    }

    void scan(const Frame& request, Operation& operation) override {
        clearUplink();
        if (request.fields.contains(Ssid)) {
            snapshotUplink();
            PreserveOperation checked(operation, [&] { verifyGcUplink(); });
            try {
                const auto selected = selectGc(request, checked);
                const auto encoded = to_string(selected.Id());
                const Bytes aep(encoded.begin(), encoded.end());
                discovery_ = Discovery{request.generation, request.fields.at(Ssid), request.fields.at(Remote),
                    request.fields.at(FrequencyMhz), aep};
                operation.found({{Aep, aep}});
            } catch (...) {
                clearUplink();
                throw;
            }
            return;
        }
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
        Operation& operation, const std::wstring& target = {},
        std::optional<Clock::time_point> stopBy = std::nullopt) {
        const auto properties = single_threaded_vector<hstring>({
            L"System.Devices.WiFiDirect.DeviceAddress", L"System.Devices.Aep.DeviceAddress",
            L"System.Devices.WiFiDirect.InformationElements", L"System.Devices.WiFiDirect.GroupId"});
        auto watcher = DeviceInformation::CreateWatcher(
            WiFiDirectDevice::GetDeviceSelector(WiFiDirectDeviceSelectorType::AssociationEndpoint), properties,
            DeviceInformationKind::AssociationEndpoint);
        struct ScanInbox {
            std::mutex mutex;
            std::map<std::wstring, DeviceInformation> devices;
            bool stopped = false;
            bool overflow = false;
        };
        auto inbox = std::make_shared<ScanInbox>();
        const auto added = watcher.Added(auto_revoke, [inbox, target](auto const&, DeviceInformation const& value) {
            std::lock_guard lock(inbox->mutex);
            if (!target.empty() && value.Id() != hstring(target)) return;
            const auto id = std::wstring(value.Id());
            if (inbox->devices.size() == 60 && !inbox->devices.contains(id)) inbox->overflow = true;
            else inbox->devices.insert_or_assign(id, value);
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
        const auto scanLimit = stopBy ? 6s : target.empty() ? 8s : 12s;
        const auto scanEnd = std::min(Clock::now() + scanLimit,
            stopBy ? *stopBy - 250ms : operation.deadline() - 150ms);
        std::map<std::wstring, DeviceInformation> found;
        try {
            for (;;) {
                operation.checkpoint();
                bool done = false;
                {
                    std::lock_guard lock(inbox->mutex);
                    if (inbox->stopped) throw Error{Unreachable};
                    if (inbox->overflow) throw gcError(Endpoint, CorrelationAmbiguous);
                    done = Clock::now() >= scanEnd || (!target.empty() && !inbox->devices.empty());
                    if (done) found.swap(inbox->devices);
                }
                if (done) break;
                std::this_thread::sleep_until(std::min(scanEnd, Clock::now() + 20ms));
            }
        } catch (...) {
            try { stop(); } catch (...) {}
            throw;
        }
        stop();
        if (stopBy) {
            // Stop is asynchronous. Do not start a WLAN scan while this watcher
            // is still draining discovery on the same adapter.
            const auto stopEnd = std::min(*stopBy, Clock::now() + 500ms);
            for (;;) {
                operation.checkpoint();
                const auto status = watcher.Status();
                if (status == DeviceWatcherStatus::Stopped) break;
                if (status == DeviceWatcherStatus::Aborted) throw Error{Unreachable};
                const auto current = Clock::now();
                if (current >= stopEnd) throw Error{Timeout};
                std::this_thread::sleep_until(std::min(stopEnd, current + 20ms));
            }
        }
        return found;
    }

    static Bytes propertyBytes(const IInspectable& property) {
        using namespace Windows::Storage::Streams;
        if (const auto buffer = property.try_as<IBuffer>()) {
            if (buffer.Length() > 4096) return {};
            const auto reader = DataReader::FromBuffer(buffer);
            Bytes bytes(reader.UnconsumedBufferLength());
            reader.ReadBytes(bytes);
            return bytes;
        }
        if (const auto value = property.try_as<IPropertyValue>(); value && value.Type() == PropertyType::UInt8Array) {
            com_array<uint8_t> bytes;
            value.GetUInt8Array(bytes);
            if (bytes.size() <= 4096) return {bytes.begin(), bytes.end()};
        }
        return {};
    }

    std::set<DeviceAddress> bssAddresses(const Bytes& ssid, uint32_t mhz, uint64_t freshSince,
                                         size_t& peakSsidHits) {
        PWLAN_BSS_LIST data = nullptr;
        const auto status = WlanGetNetworkBssList(wlan_.value, &guid_, nullptr, dot11_BSS_type_any, FALSE, nullptr, &data);
        WlanData<WLAN_BSS_LIST> list(data, WlanFreeMemory);
        std::set<DeviceAddress> matches;
        if (status != ERROR_SUCCESS || !list) return matches;
        constexpr auto entriesOffset = offsetof(WLAN_BSS_LIST, wlanBssEntries);
        if (list->dwTotalSize < entriesOffset ||
            list->dwNumberOfItems > (list->dwTotalSize - entriesOffset) / sizeof(WLAN_BSS_ENTRY)) return matches;
        const auto tableEnd = entriesOffset + size_t(list->dwNumberOfItems) * sizeof(WLAN_BSS_ENTRY);
        const auto* bytes = reinterpret_cast<const uint8_t*>(list.get());
        size_t ssidHits = 0;
        for (DWORD i = 0; i < list->dwNumberOfItems; ++i) {
            const auto& item = list->wlanBssEntries[i];
            if (item.ulChCenterFrequency != mhz * 1000 ||
                item.dot11Ssid.uSSIDLength != ssid.size() ||
                !std::ranges::equal(ssid, std::span(item.dot11Ssid.ucSSID).first(ssid.size()))) continue;
            peakSsidHits = std::max(peakSsidHits, ++ssidHits);
            if (item.ullHostTimestamp < freshSince) continue;
            const auto position = entriesOffset + sizeof(WLAN_BSS_ENTRY) * size_t(i);
            if (item.ulIeOffset > list->dwTotalSize - position) throw gcError(Endpoint, CorrelationMissing);
            const auto offset = position + item.ulIeOffset;
            if (offset < tableEnd || item.ulIeSize > list->dwTotalSize - offset)
                throw gcError(Endpoint, CorrelationMissing);
            const auto ies = parseDiscovery(std::span(bytes + offset, item.ulIeSize));
            if (!ies) throw gcError(Endpoint, CorrelationMissing);
            if (ies->address && (!ies->groupSsid || *ies->groupSsid == ssid) &&
                (!ies->frequency || ies->frequency == mhz)) matches.insert(*ies->address);
        }
        return matches;
    }

    DeviceInformation selectGc(const Frame& request, Operation& operation) {
        if (const auto aep = request.fields.find(Aep); aep != request.fields.end()) {
            const auto target = to_hstring(std::string_view(reinterpret_cast<const char*>(aep->second.data()), aep->second.size()));
            auto found = scanGc(operation, std::wstring(target));
            if (found.size() != 1) throw gcError(Endpoint, CorrelationMissing);
            return found.at(std::wstring(target));
        }
        const auto& ssid = request.fields.at(Ssid);
        const auto mhz = static_cast<uint32_t>(number(request.fields.at(FrequencyMhz)));
        DOT11_SSID dot11Ssid{};
        dot11Ssid.uSSIDLength = static_cast<ULONG>(ssid.size());
        std::ranges::copy(ssid, dot11Ssid.ucSSID);
        FILETIME now{};
        GetSystemTimeAsFileTime(&now);
        const auto timestamp = (uint64_t(now.dwHighDateTime) << 32) | now.dwLowDateTime;
        const auto freshSince = timestamp - 20'000'000; // Two seconds in FILETIME units.
        const auto discoveryEnd = operation.deadline() - 150ms;
        std::map<std::wstring, DeviceAddress> endpoints;
        std::set<DeviceAddress> observed;
        const auto isMissing = [](const Error& error) {
            return error.status == Endpoint && error.domain == 6 && error.native == CorrelationMissing;
        };
        unsigned attempts = 0;
        size_t peakSsidHits = 0;
        try {
            while (attempts < 2 && Clock::now() < discoveryEnd) {
                operation.checkpoint();
                ++attempts;
                endpoints.clear();
                observed.clear();
                const auto found = scanGc(operation, {}, discoveryEnd);
                for (const auto& [id, device] : found) {
                    const auto props = device.Properties();
                    const auto property = [&](const hstring& key) -> IInspectable {
                        return props.HasKey(key) ? props.Lookup(key) : nullptr;
                    };
                    const auto wfd = deviceAddress(propertyBytes(property(L"System.Devices.WiFiDirect.DeviceAddress")));
                    std::optional<DeviceAddress> aep;
                    if (const auto address = property(L"System.Devices.Aep.DeviceAddress").try_as<IPropertyValue>();
                        address && address.Type() == PropertyType::String) aep = deviceAddress(std::wstring_view(address.GetString()));
                    if (wfd && aep && wfd != aep) continue;
                    const auto mac = wfd ? wfd : aep;
                    if (!mac) continue;
                    const auto ies = parseDiscovery(propertyBytes(property(L"System.Devices.WiFiDirect.InformationElements")));
                    if (!ies || (ies->address && ies->address != mac)) continue;
                    endpoints.emplace(id, *mac);
                    if (ies->address == mac && ies->groupSsid == ssid && ies->frequency == mhz) observed.insert(*mac);
                }
                auto retryAfter = Clock::now();
                if (!endpoints.empty() && observed.empty() && retryAfter < discoveryEnd) {
                    operation.checkpoint();
                    const auto scanSsid = attempts == 1 ? &dot11Ssid : nullptr;
                    const bool scanRequested = WlanScan(wlan_.value, &guid_, scanSsid, nullptr, nullptr) == ERROR_SUCCESS;
                    const auto requestedAt = Clock::now();
                    const auto pollEnd = std::min(discoveryEnd, requestedAt + (scanRequested ? 5500ms : 0ms));
                    // Let an accepted WLAN scan use its window before restarting WFD discovery.
                    if (scanRequested) retryAfter = pollEnd;
                    for (;;) {
                        operation.checkpoint();
                        if (Clock::now() >= discoveryEnd) break;
                        observed = bssAddresses(ssid, mhz, freshSince, peakSsidHits);
                        const auto current = Clock::now();
                        if (!observed.empty() || current >= pollEnd) break;
                        std::this_thread::sleep_until(std::min(pollEnd, current + 250ms));
                    }
                }
                operation.checkpoint();
                try {
                    const auto selected = uniqueAep(endpoints, observed);
                    if (Clock::now() >= discoveryEnd) throw Error{Timeout};
                    return found.at(selected);
                } catch (const Error& error) {
                    if (!isMissing(error) || attempts == 2) throw;
                }
                while (Clock::now() < retryAfter) {
                    operation.checkpoint();
                    std::this_thread::sleep_until(std::min(retryAfter, Clock::now() + 250ms));
                }
            }
            operation.checkpoint();
            throw gcError(Endpoint, CorrelationMissing);
        } catch (const Error& error) {
            if (isMissing(error)) {
                std::fprintf(stderr,
                    "[Peer Transport native] gc_correlation_missing endpoints=%zu observed=%zu attempts=%u ssid_hits=%zu\n",
                    endpoints.size(), observed.size(), attempts, peakSsidHits);
                std::fflush(stderr);
            }
            throw;
        }
    }

public:
    void refresh() override {
        if (activeKind_ == JoinSta &&
            (!intent_ || !isTemporaryTarget(*intent_) || !addressPresent())) throw Error{GroupLost};
        if (activeKind_ == JoinSta && intent_->strict) verifyStrictSta();
        if (activeKind_ == StartAp) {
            if (!publisher_ || publisher_.Status() != WiFiDirectAdvertisementPublisherStatus::Started ||
                !addressPresent() ||
                (groupFrequency_ && groupFrequency(*address_) != groupFrequency_)) throw Error{GroupLost};
            verifyGcUplink();
            serviceClients();
        }
        if (activeKind_ == JoinGc &&
            (!device_ || device_.ConnectionStatus() != WiFiDirectConnectionStatus::Connected ||
             !addressPresent() || !gcEndpointPresent() ||
             (groupFrequency_ && gcFrequency(*address_) != groupFrequency_))) throw Error{GroupLost};
        if (activeKind_ == JoinGc) verifyGcUplink();
    }

    void release() override {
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
        if (pendingDevice_) {
            const auto deadline = Clock::now() + cleanupBudget;
            quiescePairing([&] { return pendingDevice_.Status() == AsyncStatus::Started; },
                [&] { pendingDevice_.Cancel(); }, [&] {
                    std::this_thread::sleep_for(20ms);
                    return Clock::now() < deadline;
                });
            if (pendingDevice_.Status() == AsyncStatus::Completed) {
                if (const auto late = pendingDevice_.GetResults()) late.Close();
            }
            pendingDevice_ = nullptr;
        }
        if (intent_) {
            if (intent_->strict) {
                try {
                    const auto outcome = restoreStrictSta(*intent_);
                    journal_.clear();
                    staOutcome_ = outcome;
                } catch (...) {
                    if (!staOutcome_) staOutcome_ = StaOutcome::RecoveryPending;
                    throw;
                }
            } else {
                restoreSta(*intent_);
                journal_.clear();
            }
            intent_.reset();
        }
        if (strictGc_ && address_) {
            const auto deadline = Clock::now() + cleanupBudget;
            while (addressPresent()) {
                if (Clock::now() >= deadline) throw Error{Timeout};
                std::this_thread::sleep_for(50ms);
            }
        }
        const bool verify = activeKind_ == StartAp || activeKind_ == JoinGc || strictGc_;
        activeKind_.reset();
        address_.reset();
        remote_.clear();
        gcSsid_.clear();
        groupFrequency_ = 0;
        strictGc_ = false;
        staDefaults_.clear();
        staBssid_.reset();
        staRequestInFlight_ = false;
        strictStaStarted_ = false;
        try {
            if (verify) verifyGcUplink();
        } catch (...) {
            clearUplink();
            throw;
        }
        clearUplink();
    }

private:
    WlanData<WLAN_CONNECTION_ATTRIBUTES> currentSta(bool strict = false) {
        DWORD size = 0;
        PVOID data = nullptr;
        const auto code = WlanQueryInterface(wlan_.value, &guid_, wlan_intf_opcode_current_connection,
                                            nullptr, &size, &data, nullptr);
        if (code == ERROR_INVALID_STATE || code == ERROR_NOT_FOUND)
            return WlanData<WLAN_CONNECTION_ATTRIBUTES>{nullptr, WlanFreeMemory};
        WlanData<WLAN_CONNECTION_ATTRIBUTES> current(static_cast<WLAN_CONNECTION_ATTRIBUTES*>(data), WlanFreeMemory);
        if (strict && (code != ERROR_SUCCESS || !current || size < sizeof(WLAN_CONNECTION_ATTRIBUTES)))
            throw osError(code == ERROR_SUCCESS ? ERROR_INVALID_DATA : code);
        return current;
    }

    bool savedProfile(const std::wstring& name) {
        DWORD flags = 0, access = 0;
        LPWSTR profile = nullptr;
        const auto status = WlanGetProfile(wlan_.value, &guid_, name.c_str(), nullptr, &profile, &flags, &access);
        WlanData<wchar_t> freeProfile(profile, WlanFreeMemory);
        return status == ERROR_SUCCESS;
    }

    std::optional<std::wstring> savedProfileFingerprint(const std::wstring& name) {
        DWORD flags = 0, access = 0;
        LPWSTR profile = nullptr;
        const auto status = WlanGetProfile(wlan_.value, &guid_, name.c_str(), nullptr, &profile, &flags, &access);
        WlanData<wchar_t> freeProfile(profile, WlanFreeMemory);
        if (status != ERROR_SUCCESS || !profile ||
            (!(flags & WLAN_PROFILE_USER) && (access & WLAN_EXECUTE_ACCESS) != WLAN_EXECUTE_ACCESS)) return {};
        const auto length = std::char_traits<wchar_t>::length(profile) * sizeof(wchar_t);
        std::array<uint8_t, 32> digest{};
        // Without WLAN_PROFILE_GET_PLAINTEXT_KEY the system retains its existing protection.
        const auto hashStatus = BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0,
            reinterpret_cast<PUCHAR>(profile), static_cast<ULONG>(length), digest.data(), static_cast<ULONG>(digest.size()));
        SecureZeroMemory(profile, length);
        if (hashStatus != 0) throw Error{Internal};
        return hex(digest);
    }

    void verifyStaIdentity(uint64_t expectedLuid) const {
        NET_LUID current{};
        NET_IFINDEX index = 0;
        GUID mapped{};
        MIB_IF_ROW2 physical{};
        physical.InterfaceLuid = luid_;
        if (expectedLuid != luid_.Value || ConvertInterfaceGuidToLuid(&guid_, &current) != NO_ERROR ||
            current.Value != expectedLuid || ConvertInterfaceLuidToIndex(&current, &index) != NO_ERROR ||
            index != index_ || ConvertInterfaceLuidToGuid(&current, &mapped) != NO_ERROR ||
            !IsEqualGUID(mapped, guid_) || GetIfEntry2(&physical) != NO_ERROR || physical.InterfaceIndex != index_ ||
            !physical.InterfaceAndOperStatusFlags.HardwareInterface) throw staError(Interface, StaAdapterChanged);
    }

    WLAN_INTERFACE_STATE staInterfaceState() {
        DWORD size = 0;
        PVOID data = nullptr;
        const auto status = WlanQueryInterface(wlan_.value, &guid_, wlan_intf_opcode_interface_state,
                                               nullptr, &size, &data, nullptr);
        WlanData<WLAN_INTERFACE_STATE> state(static_cast<WLAN_INTERFACE_STATE*>(data), WlanFreeMemory);
        if (status != NO_ERROR || size != sizeof(WLAN_INTERFACE_STATE) || !state)
            throw osError(status == NO_ERROR ? ERROR_INVALID_DATA : status);
        return *state;
    }

    static std::wstring staSsid(const WLAN_CONNECTION_ATTRIBUTES& attributes) {
        const auto& ssid = attributes.wlanAssociationAttributes.dot11Ssid;
        if (!ssid.uSSIDLength || ssid.uSSIDLength > std::size(ssid.ucSSID)) return {};
        return hex(std::span(ssid.ucSSID).first(ssid.uSSIDLength));
    }

    static std::wstring staProfileName(const WLAN_CONNECTION_ATTRIBUTES& attributes) {
        const auto name = std::wstring_view(attributes.strProfileName, std::size(attributes.strProfileName));
        const auto end = name.find(L'\0');
        return end == std::wstring_view::npos ? L"" : std::wstring(name.substr(0, end));
    }

    static bool persistentProfile(WLAN_CONNECTION_MODE mode) {
        return mode == wlan_connection_mode_profile || mode == wlan_connection_mode_auto;
    }

    std::pair<Intent, StaAdmission> strictStaAdmission(bool allowDisruption) {
        verifyStaIdentity(luid_.Value);
        try {
            if (journal_.read()) throw staError(Approval, StaPendingJournal);
        } catch (...) {
            staOutcome_ = StaOutcome::RecoveryPending;
            throw;
        }
        Intent intent{IntentType::Sta, {}, {}, {}, {}, Phase::Prepared, StrictStaIntent{luid_.Value, {}, {}, false}};
        const auto state = staInterfaceState();
        const auto now = currentSta(true);
        if (state == wlan_interface_state_disconnected && !now)
            return {std::move(intent), staAdmission(StaConnection::Disconnected, allowDisruption, false)};
        if (state != wlan_interface_state_connected || !now || now->isState != wlan_interface_state_connected)
            throw staError(Busy, StaAssociationBusy);
        if (!allowDisruption) throw staError(Approval, StaDisruptionDenied);
        intent.previous = staProfileName(*now);
        intent.strict->previousSsid = staSsid(*now);
        const bool defined = persistentProfile(now->wlanConnectionMode) &&
            now->wlanAssociationAttributes.dot11BssType == dot11_BSS_type_infrastructure &&
            !intent.previous.empty() && !intent.strict->previousSsid.empty();
        const auto fingerprint = defined ? savedProfileFingerprint(intent.previous) : std::nullopt;
        auto admission = staAdmission(StaConnection::Original, allowDisruption, fingerprint.has_value());
        intent.strict->previousFingerprint = *fingerprint;
        return {std::move(intent), admission};
    }

    bool strictTarget(const Intent& intent, const WLAN_CONNECTION_ATTRIBUTES& now) {
        const auto& security = now.wlanSecurityAttributes;
        return now.isState == wlan_interface_state_connected &&
            now.wlanConnectionMode == wlan_connection_mode_temporary_profile &&
            now.wlanAssociationAttributes.dot11BssType == dot11_BSS_type_infrastructure &&
            staProfileName(now) == intent.target && staSsid(now) == intent.identity &&
            security.bSecurityEnabled && !security.bOneXEnabled && security.dot11AuthAlgorithm == DOT11_AUTH_ALGO_RSNA_PSK &&
            security.dot11CipherAlgorithm == DOT11_CIPHER_ALGO_CCMP;
    }

    StaConnection strictStaConnection(const Intent& intent) {
        verifyStaIdentity(intent.strict->luid);
        const auto state = staInterfaceState();
        const auto now = currentSta(true);
        if (state == wlan_interface_state_disconnected && !now) return StaConnection::Disconnected;
        if (state != wlan_interface_state_connected || !now || now->isState != wlan_interface_state_connected)
            return StaConnection::Unknown;
        const auto name = staProfileName(*now);
        if (name == intent.target) return strictTarget(intent, *now) ? StaConnection::Owned : StaConnection::Unknown;
        if (!intent.previous.empty() && name == intent.previous &&
            persistentProfile(now->wlanConnectionMode) && staSsid(*now) == intent.strict->previousSsid)
            return StaConnection::Original;
        return StaConnection::Other;
    }

    bool originalProfileMatches(const Intent& intent) {
        return !intent.previous.empty() && savedProfileFingerprint(intent.previous) == intent.strict->previousFingerprint;
    }

    void watchStrictSta(const Intent& intent) {
        if (notification_) return;
        notification_ = std::make_unique<ConnectNotification>(guid_, intent.target, unhex(intent.identity),
            intent.previous, unhex(intent.strict->previousSsid));
        const auto status = WlanRegisterNotification(wlan_.value, WLAN_NOTIFICATION_SOURCE_ACM, FALSE,
            ConnectNotification::callback, notification_.get(), nullptr, nullptr);
        if (status != ERROR_SUCCESS) {
            notification_.reset();
            throw osError(status);
        }
        notification_->arm();
    }

    bool foreignStaSwitch() const { return notification_ && notification_->foreignSwitch(); }

    bool recordForeignStaSwitch(Intent& intent) {
        if (foreignStaSwitch()) recordStrictPhase(intent, Phase::Relinquishing, intent.strict->uplinkChanged);
        return intent.phase == Phase::Relinquishing;
    }

    void recordStrictPhase(Intent& intent, Phase phase, std::optional<bool> changed) {
        if (intent.phase == phase && intent.strict->uplinkChanged == changed) return;
        auto next = intent;
        next.phase = phase;
        next.strict->uplinkChanged = changed;
        journal_.write(next);
        intent = std::move(next);
        staChanged_ = changed;
    }

    StaOutcome finishStrictRestore(StaOutcome outcome) {
        stopNotification();
        return outcome;
    }

    StaOutcome restoreStrictSta(Intent& intent) {
        staOutcome_.reset();
        staChanged_ = intent.strict->uplinkChanged;
        verifyStaIdentity(intent.strict->luid);
        watchStrictSta(intent);
        const auto deadline = Clock::now() + cleanupBudget;
        auto last = StaConnection::Unknown;
        auto since = Clock::now();
        for (;;) {
            const auto current = strictStaConnection(intent);
            if (current != last) { last = current; since = Clock::now(); }
            const auto reason = notification_->read();
            if ((current == StaConnection::Owned || (reason && *reason == WLAN_REASON_CODE_SUCCESS)) &&
                intent.phase == Phase::Submitted)
                recordStrictPhase(intent, Phase::Owned, !intent.previous.empty());
            if (intent.phase == Phase::Submitted && reason && *reason != WLAN_REASON_CODE_SUCCESS)
                recordStrictPhase(intent, Phase::Rejected, intent.strict->uplinkChanged);
            const auto settleTime = intent.phase == Phase::Submitted ? 3s : 450ms;
            const auto settled = (intent.phase != Phase::Submitted || !staRequestInFlight_) &&
                Clock::now() - since >= settleTime;
            const auto existing = current == StaConnection::Owned || current == StaConnection::Original ||
                (settled && current == StaConnection::Disconnected);
            const auto original = existing && originalProfileMatches(intent);
            const auto decision = strictStaAction(intent, current, recordForeignStaSwitch(intent), settled, original);
            if (decision != StrictStaAction::Wait && strictStaConnection(intent) == current) {
                const auto latest = strictStaAction(intent, current, recordForeignStaSwitch(intent), settled, original);
                if (latest == StrictStaAction::UserOverride ||
                    (current == StaConnection::Original && !original))
                    return finishStrictRestore(StaOutcome::UserOverride);
                if (latest == StrictStaAction::Complete)
                    return finishStrictRestore(intent.previous.empty() ? StaOutcome::PreviouslyDisconnected :
                        StaOutcome::Restored);
                if (latest == StrictStaAction::MissingProfile) {
                    staOutcome_ = StaOutcome::RestoreFailed;
                    throw staError(Approval, StaOriginalUnsafe);
                }
                if (latest != StrictStaAction::Wait) return dispatchStrictRestore(intent, latest, current);
            }
            if (Clock::now() >= deadline) throw staError(Busy, StaRestorationUnconfirmed);
            std::this_thread::sleep_for(50ms);
        }
    }

    StaOutcome dispatchStrictRestore(Intent& intent, StrictStaAction decision, StaConnection expected) {
        recordStrictPhase(intent, Phase::Restoring, !intent.previous.empty());
        const auto current = strictStaConnection(intent);
        if (const auto override = strictStaAction(intent, current, recordForeignStaSwitch(intent), true, true);
            override == StrictStaAction::UserOverride) return finishStrictRestore(StaOutcome::UserOverride);
        if (intent.phase == Phase::Relinquishing) throw staError(Busy, StaRestorationUnconfirmed);
        if (current == StaConnection::Original && originalProfileMatches(intent))
            return finishStrictRestore(StaOutcome::Restored);
        if (current != expected) throw staError(Busy, StaRestorationUnconfirmed);
        if (decision == StrictStaAction::Restore && !originalProfileMatches(intent)) {
            staOutcome_ = StaOutcome::RestoreFailed;
            throw staError(Approval, StaOriginalUnsafe);
        }
        if (strictStaConnection(intent) != current || recordForeignStaSwitch(intent))
            throw staError(Busy, StaRestorationUnconfirmed);
        DWORD status = ERROR_SUCCESS;
        if (decision == StrictStaAction::Disconnect) {
            status = WlanDisconnect(wlan_.value, &guid_, nullptr);
        } else {
            WLAN_CONNECTION_PARAMETERS restore{};
            restore.wlanConnectionMode = wlan_connection_mode_profile;
            restore.strProfile = intent.previous.c_str();
            restore.dot11BssType = dot11_BSS_type_infrastructure;
            status = WlanConnect(wlan_.value, &guid_, &restore, nullptr);
        }
        if (status != ERROR_SUCCESS) {
            staOutcome_ = StaOutcome::RestoreFailed;
            throw osError(status);
        }
        const auto deadline = Clock::now() + cleanupBudget;
        while (Clock::now() < deadline) {
            const auto observed = strictStaConnection(intent);
            const auto action = strictStaAction(intent, observed, recordForeignStaSwitch(intent), true, true);
            if (action == StrictStaAction::UserOverride)
                return finishStrictRestore(StaOutcome::UserOverride);
            if (intent.phase == Phase::Relinquishing) throw staError(Busy, StaRestorationUnconfirmed);
            if (observed == StaConnection::Original && originalProfileMatches(intent))
                return finishStrictRestore(StaOutcome::Restored);
            if (observed == StaConnection::Disconnected && intent.previous.empty())
                return finishStrictRestore(StaOutcome::PreviouslyDisconnected);
            std::this_thread::sleep_for(50ms);
        }
        staOutcome_ = StaOutcome::RestoreFailed;
        throw staError(Timeout, StaRestorationUnconfirmed);
    }

    using AddressCreations = std::map<Address, int64_t>;

    AddressCreations selectedAddressCreations() const {
        PMIB_UNICASTIPADDRESS_TABLE table = nullptr;
        const auto status = GetUnicastIpAddressTable(AF_INET, &table);
        if (status != NO_ERROR) throw osError(status);
        std::unique_ptr<MIB_UNICASTIPADDRESS_TABLE, decltype(&FreeMibTable)> addresses(table, FreeMibTable);
        AddressCreations result;
        for (ULONG i = 0; i < table->NumEntries; ++i) {
            const auto& row = table->Table[i];
            if (row.InterfaceLuid.Value == luid_.Value && row.InterfaceIndex == index_)
                result.emplace(sockaddrBytes(reinterpret_cast<const SOCKADDR*>(&row.Address)),
                    row.CreationTimeStamp.QuadPart);
        }
        return result;
    }

    bool strictDirectRoute(const InterfaceAddress& local, const Address& remote) {
        if (!staSubnetContains(local.ip, remote, local.prefix)) return false;
        SOCKADDR_INET source{}, destination{}, bestSource{};
        source.si_family = destination.si_family = AF_INET;
        std::ranges::copy(local.ip, reinterpret_cast<uint8_t*>(&source.Ipv4.sin_addr));
        std::ranges::copy(remote, reinterpret_cast<uint8_t*>(&destination.Ipv4.sin_addr));
        MIB_IPFORWARD_ROW2 route{};
        return GetBestRoute2(&luid_, index_, &source, &destination, 0, &route, &bestSource) == NO_ERROR &&
            route.InterfaceLuid.Value == luid_.Value && route.InterfaceIndex == index_ &&
            route.NextHop.si_family == AF_INET && route.NextHop.Ipv4.sin_addr.s_addr == INADDR_ANY &&
            route.DestinationPrefix.PrefixLength == local.prefix && bestSource.si_family == AF_INET &&
            bestSource.Ipv4.sin_addr.s_addr == source.Ipv4.sin_addr.s_addr;
    }

    DefaultRoutes strictDefaultRoutes(bool selectedCanChange) {
        auto observed = defaultRoutes();
        if (selectedCanChange)
            std::erase_if(observed, [&](const auto& route) { return std::get<1>(route) == luid_.Value; });
        return observed;
    }

    std::optional<Fields> strictStaEvidence(const WLAN_CONNECTION_ATTRIBUTES& now, const AddressCreations& baseline,
                                             const Address& expectedPeer, ULONG frequency) {
        const auto creations = selectedAddressCreations();
        std::optional<InterfaceAddress> selected;
        for (const auto& local : interfaceAddresses()) {
            if (local.luid.Value != luid_.Value || local.index != index_ || local.ip.size() != 4 ||
                !local.fromDhcp || !local.leaseLifetime) continue;
            const auto old = baseline.find(local.ip), newer = creations.find(local.ip);
            if (newer == creations.end() || !staFreshAddress(old == baseline.end() ? std::nullopt :
                std::optional{old->second}, newer->second)) continue;
            if (local.dhcpServer != expectedPeer || !strictDirectRoute(local, local.dhcpServer)) continue;
            if (selected) throw staError(Endpoint, StaRouteChanged);
            selected = local;
        }
        if (!selected) return {};
        if (const auto currentFrequency = groupFrequency(*selected); currentFrequency && currentFrequency != frequency)
            throw staError(Endpoint, StaFrequencyMismatch);
        const auto confirmed = currentSta(true);
        if (!confirmed || !strictTarget(*intent_, *confirmed) || foreignStaSwitch() ||
            !std::ranges::equal(confirmed->wlanAssociationAttributes.dot11Bssid, now.wlanAssociationAttributes.dot11Bssid))
            throw staError(Endpoint, StaTargetChanged);
        verifyStaIdentity(intent_->strict->luid);
        auto fields = endpoints(*selected);
        if (fields.at(Guid) != wireGuid(guid_)) throw staError(Interface, StaAdapterChanged);
        address_ = *selected;
        remote_ = selected->dhcpServer;
        groupFrequency_ = frequency;
        staBssid_.emplace();
        std::ranges::copy(now.wlanAssociationAttributes.dot11Bssid, staBssid_->begin());
        fields.emplace(Remote, remote_);
        fields.emplace(FrequencyMhz, scalar(frequency));
        return fields;
    }

    void verifyStrictSta() {
        verifyStaIdentity(intent_->strict->luid);
        const auto now = currentSta(true);
        if (!now || !strictTarget(*intent_, *now) || foreignStaSwitch() ||
            !std::ranges::equal(now->wlanAssociationAttributes.dot11Bssid, *staBssid_))
            throw staError(GroupLost, StaTargetChanged);
        auto frequency = connectionBssFrequency(guid_, *now);
        if (!frequency) frequency = groupFrequency(*address_);
        if (frequency != groupFrequency_) throw staError(GroupLost, StaFrequencyMismatch);
        const auto addresses = interfaceAddresses();
        const auto present = std::ranges::find_if(addresses, [&](const auto& local) {
            return local.luid.Value == luid_.Value && local.index == index_ && local.ip == address_->ip &&
                local.fromDhcp && local.leaseLifetime && local.dhcpServer == remote_ && local.prefix == address_->prefix;
        });
        if (present == addresses.end() || !strictDirectRoute(*present, remote_) ||
            strictDefaultRoutes(!intent_->previous.empty()) != staDefaults_)
            throw staError(GroupLost, StaRouteChanged);
    }

    Fields joinStrictSta(const Frame& request, Operation& operation) {
        auto [intent, admission] = strictStaAdmission(request.fields.contains(StaAllowDisruption));
        intent.operation = nonce();
        intent.target = L"BetterHv-" + intent.operation;
        intent.identity = hex(request.fields.at(Ssid));
        const bool wasAssociated = admission == StaAdmission::Associated;
        const auto originalAddresses = selectedAddressCreations();
        staDefaults_ = strictDefaultRoutes(wasAssociated);
        operation.checkpoint();
        journal_.write(intent);
        intent_ = std::move(intent);
        strictStaStarted_ = true;
        watchStrictSta(*intent_);
        auto profile = temporaryProfile(*intent_, request.fields.at(Pass));
        const auto wipe = [size = profile.size()](wchar_t* value) { SecureZeroMemory(value, size * sizeof(wchar_t)); };
        const std::unique_ptr<wchar_t, decltype(wipe)> clearProfile(profile.data(), wipe);
        auto verifyOriginal = [&] {
            const auto expected = wasAssociated ? StaConnection::Original : StaConnection::Disconnected;
            if ((wasAssociated && !originalProfileMatches(*intent_)) || foreignStaSwitch() ||
                strictStaConnection(*intent_) != expected || strictDefaultRoutes(wasAssociated) != staDefaults_)
                throw staError(Approval, StaTargetChanged);
        };
        verifyOriginal();
        operation.checkpoint();
        recordStrictPhase(*intent_, Phase::Submitted, wasAssociated ? std::nullopt : std::optional{false});
        try {
            verifyOriginal();
            operation.checkpoint();
        } catch (...) {
            recordStrictPhase(*intent_, Phase::Prepared, false);
            throw;
        }
        WLAN_CONNECTION_PARAMETERS connection{};
        connection.wlanConnectionMode = wlan_connection_mode_temporary_profile;
        connection.strProfile = profile.c_str();
        connection.dot11BssType = dot11_BSS_type_infrastructure;
        const auto status = WlanConnect(wlan_.value, &guid_, &connection, nullptr);
        SecureZeroMemory(profile.data(), profile.size() * sizeof(wchar_t));
        if (status != ERROR_SUCCESS) {
            recordStrictPhase(*intent_, Phase::Prepared, false);
            throw osError(status);
        }
        staRequestInFlight_ = true;
        const auto expectedFrequency = number(request.fields.at(FrequencyMhz));
        const auto& expectedPeer = request.fields.at(Remote);
        auto lastScan = Clock::time_point{};
        for (;;) {
            operation.checkpoint();
            verifyStaIdentity(intent_->strict->luid);
            if (foreignStaSwitch()) throw staError(Unreachable, StaTargetChanged);
            if (strictDefaultRoutes(wasAssociated) != staDefaults_) throw staError(Endpoint, StaRouteChanged);
            const auto reason = notification_->read();
            if (reason && *reason != WLAN_REASON_CODE_SUCCESS) {
                recordStrictPhase(*intent_, Phase::Rejected, intent_->strict->uplinkChanged);
                throw Error{Auth, 3, *reason};
            }
            const auto now = currentSta(true);
            if (now && strictTarget(*intent_, *now)) {
                recordStrictPhase(*intent_, Phase::Owned, wasAssociated);
                if (reason) {
                    if (const auto frequency = connectionBssFrequency(guid_, *now)) {
                        if (frequency != expectedFrequency) throw staError(Endpoint, StaFrequencyMismatch);
                        if (auto fields = strictStaEvidence(*now, originalAddresses, expectedPeer, frequency))
                            return std::move(*fields);
                    } else if (Clock::now() - lastScan >= 2s) {
                        auto ssid = now->wlanAssociationAttributes.dot11Ssid;
                        WlanScan(wlan_.value, &guid_, &ssid, nullptr, nullptr);
                        lastScan = Clock::now();
                    }
                }
            }
            std::this_thread::sleep_for(60ms);
        }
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
        const auto expected = assessStaConnection(intent);
        const auto original = decision == StaRecovery::Restore && savedProfile(intent.previous);
        const auto current = assessStaConnection(intent);
        const auto fresh = staRecovery(intent.phase, current, intent.previous, original);
        if (fresh == StaRecovery::NoChange) return;
        if (expected != current || fresh == StaRecovery::Retry || fresh != decision) throw Error{Busy};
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

    ULONG groupFrequency(const InterfaceAddress& address) {
        GUID groupGuid{};
        if (ConvertInterfaceLuidToGuid(&address.luid, &groupGuid) != NO_ERROR) return 0;
        DWORD size = 0;
        PVOID data = nullptr;
        // Query the provisioned WFD port. The infrastructure port can be on a different channel.
        const auto status = WlanQueryInterface(wlan_.value, &groupGuid, wlan_intf_opcode_channel_number,
                                              nullptr, &size, &data, nullptr);
        WlanData<ULONG> channel(static_cast<ULONG*>(data), WlanFreeMemory);
        if (status != ERROR_SUCCESS || !channel || size != sizeof(ULONG)) return 0;
        return legacyGroupFrequency(*channel);
    }

    ULONG gcFrequency(const InterfaceAddress& address) {
        if (const auto frequency = groupFrequency(address)) return frequency;
        // Some drivers expose connection details without the channel opcode. Use
        // its exact SSID and BSSID to constrain a current BSS observation on the
        // same group port. The BSSID is only compared with another BSSID.
        GUID groupGuid{};
        if (gcSsid_.empty() || ConvertInterfaceLuidToGuid(&address.luid, &groupGuid) != NO_ERROR) return 0;
        DWORD size = 0;
        PVOID data = nullptr;
        const auto status = WlanQueryInterface(wlan_.value, &groupGuid, wlan_intf_opcode_current_connection,
            nullptr, &size, &data, nullptr);
        WlanData<WLAN_CONNECTION_ATTRIBUTES> current(static_cast<WLAN_CONNECTION_ATTRIBUTES*>(data), WlanFreeMemory);
        if (status != ERROR_SUCCESS || size != sizeof(WLAN_CONNECTION_ATTRIBUTES) || !current ||
            current->isState != wlan_interface_state_connected) return 0;
        const auto& ssid = current->wlanAssociationAttributes.dot11Ssid;
        if (ssid.uSSIDLength != gcSsid_.size() ||
            !std::ranges::equal(std::span(ssid.ucSSID).first(gcSsid_.size()), gcSsid_)) return 0;
        const auto frequency = connectionBssFrequency(groupGuid, *current);
        return validGroupFrequency(frequency) ? frequency : 0;
    }

    ULONG connectionBssFrequency(const GUID& groupGuid, const WLAN_CONNECTION_ATTRIBUTES& current) {
        const auto& association = current.wlanAssociationAttributes;
        auto ssid = association.dot11Ssid;
        if (!ssid.uSSIDLength || ssid.uSSIDLength > std::size(ssid.ucSSID)) return 0;
        PWLAN_BSS_LIST bss = nullptr;
        const auto listed = WlanGetNetworkBssList(wlan_.value, &groupGuid, &ssid,
            association.dot11BssType, current.wlanSecurityAttributes.bSecurityEnabled, nullptr, &bss);
        WlanData<WLAN_BSS_LIST> list(bss, WlanFreeMemory);
        constexpr auto offset = offsetof(WLAN_BSS_LIST, wlanBssEntries);
        if (listed != ERROR_SUCCESS || !list || list->dwTotalSize < offset ||
            list->dwNumberOfItems > (list->dwTotalSize - offset) / sizeof(WLAN_BSS_ENTRY)) return 0;
        FILETIME stamp{};
        GetSystemTimeAsFileTime(&stamp);
        const auto now = (uint64_t(stamp.dwHighDateTime) << 32) | stamp.dwLowDateTime;
        const auto fresh = now - 100'000'000; // ten seconds, in FILETIME units
        ULONG frequency = 0;
        for (DWORD i = 0; i < list->dwNumberOfItems; ++i) {
            const auto& item = list->wlanBssEntries[i];
            if (item.ullHostTimestamp < fresh || item.ullHostTimestamp > now ||
                item.dot11Ssid.uSSIDLength != ssid.uSSIDLength ||
                !std::ranges::equal(std::span(item.dot11Ssid.ucSSID).first(ssid.uSSIDLength),
                    std::span(ssid.ucSSID).first(ssid.uSSIDLength)) ||
                !std::ranges::equal(item.dot11Bssid, association.dot11Bssid)) continue;
            const auto observed = item.ulChCenterFrequency / 1000;
            if (item.ulChCenterFrequency % 1000 || !observed ||
                (frequency && frequency != observed)) return 0;
            frequency = observed;
        }
        return frequency;
    }

    void snapshotUplink() {
        clearUplink();
        originalDefaults_ = defaultRoutes();
        if (const auto current = currentSta(true)) originalUplink_ = *current;
        originalAddresses_ = uplinkAddresses();
        if (!uplinkUnchanged() || defaultRoutes() != originalDefaults_) throw gcError(GroupLost, UplinkChanged);
    }

    void clearUplink() {
        discovery_.reset();
        originalUplink_.reset();
        originalDefaults_.clear();
        originalAddresses_.clear();
    }

    std::set<Address> uplinkAddresses() const {
        std::set<Address> result;
        for (const auto& address : interfaceAddresses())
            if (address.luid.Value == luid_.Value && address.index == index_ && address.ip.size() == 4)
                result.insert(address.ip);
        return result;
    }

    void verifyGcUplink() {
        if (!uplinkUnchanged() || defaultRoutes() != originalDefaults_ || uplinkAddresses() != originalAddresses_)
            throw gcError(GroupLost, UplinkChanged);
    }

    Fields startAp(Operation& operation) {
        snapshotUplink();
        const auto existing = interfaceAddresses();
        auto id = nonce();
        const auto ssid = L"DIRECT-BH-" + id.substr(0, 16);
        auto pass = nonce();
        const auto clearPass = [size = pass.size()](wchar_t* secret) {
            SecureZeroMemory(secret, size * sizeof(wchar_t));
        };
        const std::unique_ptr<wchar_t, decltype(clearPass)> passGuard(pass.data(), clearPass);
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
            verifyGcUplink();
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
                    address_ = selected;
                    auto fields = endpoints(*selected);
                    groupFrequency_ = groupFrequency(*selected);
                    if (groupFrequency_) fields.emplace(FrequencyMhz, scalar(groupFrequency_));
                    const auto encodedSsid = to_string(ssid);
                    fields.emplace(Ssid, Bytes(encodedSsid.begin(), encodedSsid.end()));
                    Bytes password(pass.size());
                    std::ranges::transform(pass, password.begin(), [](wchar_t c) { return static_cast<uint8_t>(c); });
                    fields.emplace(Pass, std::move(password));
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

    Fields joinGc(const Frame& request, Operation& rawOperation) {
        const auto& fields = request.fields;
        strictGc_ = fields.contains(Ssid);
        if (strictGc_) gcSsid_ = fields.at(Ssid);
        if (discovery_ && discovery_->generation == request.generation) {
            if (!strictGc_ || !fields.contains(Aep) || fields.at(Ssid) != discovery_->ssid ||
                fields.at(Remote) != discovery_->remote || fields.at(FrequencyMhz) != discovery_->frequency ||
                fields.at(Aep) != discovery_->aep) throw gcError(Endpoint, CorrelationMissing);
            discovery_.reset();
        } else {
            snapshotUplink();
        }
        PreserveOperation operation(rawOperation, [&] { verifyGcUplink(); });
        const auto selected = selectGc(request, operation);
        const auto target = selected.Id();
        const auto encoded = to_string(target);
        const Bytes aep(encoded.begin(), encoded.end());
        const WiFiDirectConnectionParameters parameters;
        parameters.GroupOwnerIntent(0);
        parameters.PreferredPairingProcedure(WiFiDirectPairingProcedure::Invitation);
        operation.checkpoint();
        const auto alreadyPaired = selected.Pairing().IsPaired();
        if (!alreadyPaired) {
            if (!selected.Pairing().CanPair()) throw Error{Approval};
            if (strictGc_) operation.progress(OsPairing);
            if (request.fields.contains(SystemPairing)) {
                pendingPair_ = selected.Pairing().PairAsync(DevicePairingProtectionLevel::Default, parameters);
                const auto status = await(pendingPair_, &operation).Status();
                pendingPair_ = nullptr;
                if (status == DevicePairingResultStatus::Failed) {
                    if (strictGc_) operation.progress(OsPairingFallback);
                    parameters.PreferenceOrderedConfigurationMethods().Append(WiFiDirectConfigurationMethod::PushButton);
                    pairGc(selected, operation, aep, parameters, true);
                } else {
                    checkPairResult(status);
                }
            } else {
                pairGc(selected, operation, aep, parameters);
            }
        }
        connectGc(target, parameters, operation);
        if (!device_ && alreadyPaired) {
            // A newly recreated group can advertise before the saved association can reconnect.
            const auto ready = Clock::now() + 1s;
            while (Clock::now() < ready) {
                operation.checkpoint();
                std::this_thread::sleep_for(50ms);
            }
            auto refreshed = scanGc(operation, std::wstring(target));
            if (!refreshed.empty() && refreshed.at(std::wstring(target)).Pairing().IsPaired())
                connectGc(target, parameters, operation);
        }
        if (!device_) throw Error{Unreachable};
        if (strictGc_) operation.progress(Connected);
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
            if (auto endpoint = selector.result(now >= endpointDeadline, !strictGc_ && now >= ipv6Ready)) {
                const auto& local = endpoint->local;
                if (local.luid.Value == luid_.Value || !local.index || local.index == index_ ||
                    originalAddresses_.contains(local.ip))
                    throw Error{Interface};
                address_ = local;
                remote_ = endpoint->remote;
                if (strictGc_ && remote_ != fields.at(Remote)) throw gcError(Endpoint, RemoteMismatch);
                if (strictGc_) {
                    const auto until = std::min(operation.deadline() - 150ms, Clock::now() + 3s);
                    do {
                        operation.checkpoint();
                        if (device_.ConnectionStatus() != WiFiDirectConnectionStatus::Connected ||
                            !addressPresent() || !gcEndpointPresent()) throw Error{GroupLost};
                        groupFrequency_ = gcFrequency(local);
                        if (groupFrequency_) break;
                        std::this_thread::sleep_for(50ms);
                    } while (Clock::now() < until);
                    if (!groupFrequency_) throw gcError(Endpoint, FrequencyUnavailable);
                    if (groupFrequency_ != number(fields.at(FrequencyMhz))) throw gcError(Endpoint, FrequencyMismatch);
                }
                operation.checkpoint();
                auto result = endpoints(local);
                result.emplace(Remote, remote_);
                if (groupFrequency_) result.emplace(FrequencyMhz, scalar(groupFrequency_));
                return result;
            }
            std::this_thread::sleep_for(50ms);
        }
    }

    void connectGc(const hstring& target, const WiFiDirectConnectionParameters& parameters,
                   Operation& operation) {
        operation.checkpoint();
        pendingDevice_ = WiFiDirectDevice::FromIdAsync(target, parameters);
        device_ = await(pendingDevice_, &operation);
        pendingDevice_ = nullptr;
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
            return state.luid.Value == address_->luid.Value && state.index == address_->index && state.ip == address_->ip;
        });
    }

    bool gcEndpointPresent() {
        if (!address_ || !device_) return false;
        for (const auto& endpoint : device_.GetConnectionEndpointPairs()) {
            if (hostAddress(endpoint.LocalHostName()).ip == address_->ip &&
                hostAddress(endpoint.RemoteHostName()).ip == remote_) return true;
        }
        return false;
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
    ULONG groupFrequency_ = 0;
    Address remote_;
    Bytes gcSsid_;
    bool strictGc_ = false;
    struct Discovery {
        uint64_t generation;
        Bytes ssid, remote, frequency, aep;
    };
    std::optional<Discovery> discovery_;
    DefaultRoutes originalDefaults_;
    DefaultRoutes staDefaults_;
    std::optional<std::array<uint8_t, 6>> staBssid_;
    std::optional<StaOutcome> staOutcome_;
    std::optional<bool> staChanged_;
    bool staRequestInFlight_ = false;
    bool strictStaStarted_ = false;
    std::set<Address> originalAddresses_;
    std::optional<WLAN_CONNECTION_ATTRIBUTES> originalUplink_;
    std::shared_ptr<PlatformInbox> inbox_;
    WiFiDirectAdvertisementPublisher publisher_{nullptr};
    WiFiDirectConnectionListener listener_{nullptr};
    event_token publisherToken_{};
    event_token requestToken_{};
    WiFiDirectDevice device_{nullptr};
    IAsyncOperation<DevicePairingResult> pendingPair_{nullptr};
    IAsyncOperation<WiFiDirectDevice> pendingDevice_{nullptr};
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
    const auto operation = nonce();
    Intent strict{IntentType::Sta, operation, L"saved-profile", L"BetterHv-" + operation,
        L"4449524543542d6162", Phase::Owned, StrictStaIntent{801, L"70656572", std::wstring(64, L'a'), true}};
    const std::string testPassword = "test-wireless-passphrase";
    const auto profile = temporaryProfile(strict, Bytes(testPassword.begin(), testPassword.end()));
    if (profile.find(L"test-wireless-passphrase") == std::wstring::npos) throw Error{Internal};
    reopened.write(strict);
    const auto loadedStrict = Journal(key, sid).read();
    if (!loadedStrict || !loadedStrict->strict || loadedStrict->strict->luid != 801 ||
        loadedStrict->strict->previousFingerprint != strict.strict->previousFingerprint ||
        loadedStrict->strict->previousSsid != strict.strict->previousSsid ||
        loadedStrict->strict->uplinkChanged != true || loadedStrict->phase != Phase::Owned)
        throw Error{Internal};
    const auto strictBytes = persisted(reopened);
    strict.strict->uplinkChanged.reset();
    strict.phase = Phase::Relinquishing;
    reopened.write(strict);
    const auto changedUnknown = Journal(key, sid).read();
    if (!changedUnknown || !changedUnknown->strict || changedUnknown->strict->uplinkChanged ||
        changedUnknown->phase != Phase::Relinquishing) throw Error{Internal};
    for (const auto& bytes : {gcBytes, staBytes, strictBytes}) {
        for (const auto* forbidden : {L"test-wireless-passphrase", L"872346", L"<WLANProfile", L"<keyMaterial>"})
            if (bytes.find(forbidden) != std::wstring::npos) throw Error{Internal};
    }
    reopened.clear();
    if (Journal(key, sid).read()) throw Error{Internal};
}
#endif
}
