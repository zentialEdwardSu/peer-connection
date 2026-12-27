#include "pt_wfd_platform.hpp"
#include "pt_wfd_ap_clients.hpp"
#include "pt_wfd_discovery.hpp"
#include "pt_wfd_interface.hpp"
#include "pt_wfd_pairing.hpp"
#include "pt_wfd_recovery.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <aclapi.h>
#include <bcrypt.h>
#include <iphlpapi.h>
#include <objbase.h>
#include <sddl.h>
#include <shlobj.h>
#include <exception>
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
#include <filesystem>
#include <functional>
#include <iomanip>
#include <map>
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
constexpr auto temporaryProfilePrefix = L"peer-connection-";

struct PreserveOperation final : Operation {
    Operation& inner;
    std::function<void()> verify;
    PreserveOperation(Operation& operation, std::function<void()> check)
        : inner(operation), verify(std::move(check)) {}
    Clock::time_point deadline() const override { return inner.deadline(); }
    void checkpoint() override { inner.checkpoint(); verify(); }
    void found(const Fields& fields) override { inner.found(fields); }
    bool pair(const Fields& ceremony, pt_wfd_pin& pin) override { checkpoint(); return inner.pair(ceremony, pin); }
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

Bytes canonicalGuid(const GUID& guid) {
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
        // An elevated token can default ownership to the Administrators group.
        // The journal requires both the owner and the protected ACL to match the user.
        const auto sddl = L"O:" + sid + L"D:P(A;;GA;;;" + sid + L")";
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.c_str(), SDDL_REVISION_1, &attributes.lpSecurityDescriptor, nullptr)) throw osError(GetLastError());
    }
    ~PrivateSecurity() { LocalFree(attributes.lpSecurityDescriptor); }
    SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), nullptr, FALSE};
};

// Keep the checked directory open without FILE_SHARE_DELETE for the journal lifetime.
void verifyJournalDirectory(HANDLE directory, const std::wstring& sid) {
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(directory, &info)) throw osError(GetLastError());
    if (!(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) throw osError(ERROR_ACCESS_DENIED);
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    PSID owner = nullptr;
    PACL acl = nullptr;
    const auto result = GetSecurityInfo(directory, SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &owner, nullptr, &acl, nullptr, &descriptor);
    if (result != ERROR_SUCCESS) throw osError(result);
    const std::unique_ptr<void, decltype(&LocalFree)> guard(descriptor, LocalFree);
    PSID expected = nullptr;
    if (!ConvertStringSidToSidW(sid.c_str(), &expected)) throw osError(GetLastError());
    const std::unique_ptr<void, decltype(&LocalFree)> release(expected, LocalFree);
    SECURITY_DESCRIPTOR_CONTROL control{};
    DWORD revision{};
    void* raw = nullptr;
    if (!owner || !EqualSid(owner, expected) || !acl || acl->AceCount != 1 ||
        !GetSecurityDescriptorControl(descriptor, &control, &revision) || !(control & SE_DACL_PROTECTED) ||
        !GetAce(acl, 0, &raw)) throw osError(ERROR_ACCESS_DENIED);
    const auto ace = static_cast<ACCESS_ALLOWED_ACE*>(raw);
    if (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE || !EqualSid(&ace->SidStart, expected))
        throw osError(ERROR_ACCESS_DENIED);
}

class Journal {
public:
    static std::filesystem::path localData() {
        PWSTR directory = nullptr;
        const auto status = SHGetKnownFolderPath(FOLDERID_LocalAppData, KF_FLAG_DEFAULT, nullptr, &directory);
        const std::unique_ptr<wchar_t, decltype(&CoTaskMemFree)> release(directory, CoTaskMemFree);
        if (FAILED(status) || !directory) throw Error{Internal};
        return std::filesystem::path(directory);
    }

    Journal(const std::wstring& adapter, const std::wstring& sid,
            const std::filesystem::path& base = localData()) : adapter_(adapter), security_(sid) {
        if (!base.is_absolute()) throw Error{Internal};
        const auto parent = base / L"peer-connection-wireless";
        if (!CreateDirectoryW(parent.c_str(), &security_.attributes) && GetLastError() != ERROR_ALREADY_EXISTS)
            throw osError(GetLastError());
        parent_.value = CreateFileW(parent.c_str(), FILE_READ_ATTRIBUTES | READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (parent_.value == INVALID_HANDLE_VALUE) throw osError(GetLastError());
        verifyJournalDirectory(parent_.value, sid);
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
                !isHex(value.operation, 32, 32) || value.target != temporaryProfilePrefix + value.operation ||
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

    void write(const Intent& value) {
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
            if (!MoveFileExW(temporary.c_str(), path_.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
                throw osError(GetLastError());
        } catch (...) {
            DeleteFileW(temporary.c_str());
            throw;
        }
    }

    void clear() {
        if (!DeleteFileW(path_.c_str()) && GetLastError() != ERROR_FILE_NOT_FOUND) throw osError(GetLastError());
    }

private:
    std::wstring adapter_;
    PrivateSecurity security_;
    Handle parent_;
    std::filesystem::path path_;
};

struct AdapterLock {
    Handle handle;
    explicit AdapterLock(const std::wstring& adapter, const std::wstring& sid) {
        PrivateSecurity security(sid);
        // Cross-session exclusion is intentional. SeCreateGlobalPrivilege applies to
        // global file mappings and symbolic links, not named mutexes.
        const auto name = LR"(Global\peer-connection.WFD.)" + sid + L"." + adapter;
        handle.value = CreateMutexW(&security.attributes, FALSE, name.c_str());
        if (!handle.value) throw osError(GetLastError());
        const auto result = WaitForSingleObject(handle.value, 0);
        if (result != WAIT_OBJECT_0 && result != WAIT_ABANDONED) throw Error{Busy};
    }
    ~AdapterLock() { ReleaseMutex(handle.value); }
};

template<class Async>
auto await(Async operation, Operation& state) {
    try {
        while (operation.Status() == AsyncStatus::Started) {
            state.checkpoint();
            std::this_thread::sleep_for(20ms);
        }
        state.checkpoint();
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
    return canonicalGuid(guid);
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

void appendEscapedXml(std::wstring& result, std::string_view ascii) {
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
}

std::wstring temporaryProfile(const Intent& intent, std::string_view password) {
    std::wstring profile = L"<WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\"><name>" + intent.target +
        L"</name><SSIDConfig><SSID><hex>" + intent.identity +
        L"</hex></SSID></SSIDConfig><connectionType>ESS</connectionType><connectionMode>manual</connectionMode>"
        L"<MSM><security><authEncryption><authentication>WPA2PSK</authentication><encryption>AES</encryption>"
        L"<useOneX>false</useOneX></authEncryption><sharedKey><keyType>passPhrase</keyType>"
        L"<protected>false</protected><keyMaterial>";
    constexpr std::wstring_view suffix = L"</keyMaterial></sharedKey></security></MSM></WLANProfile>";
    profile.reserve(profile.size() + 6 * password.size() + suffix.size());
    appendEscapedXml(profile, password);
    profile += suffix;
    return profile;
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
        if (ConvertInterfaceGuidToLuid(&guid_, &luid_) != NO_ERROR ||
            ConvertInterfaceLuidToIndex(&luid_, &index_) != NO_ERROR) throw Error{Interface};
        verifyStaIdentity(luid_.Value);
        staInterfaceState(); // Query the chosen WLAN interface directly.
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

    void recover() override { recoverAdapter(false); }

    Fields staCheck(bool allowDisruption) override {
        staOutcome_.reset();
        staChanged_.reset();
        auto [intent, admission] = admitStation(allowDisruption);
        return {.sta_association = static_cast<uint32_t>(admission)};
    }

    void recoverSta() override { recoverAdapter(true); }

    void recoverAdapter(bool handoff) {
        staOutcome_.reset();
        staChanged_.reset();
        try {
            auto pending = intent_ ? intent_ : journal_.read();
            if (pending && pending->strict.has_value() != handoff)
                throw staError(Approval, StaPendingJournal);
            // A legacy pairing record cannot prove ownership of a system pairing.
            if (pending && pending->type == IntentType::Gc) journal_.clear();
            else intent_ = std::move(pending);
            release();
        } catch (...) {
            if (!staOutcome_) staOutcome_ = StaOutcome::RecoveryPending;
            throw;
        }
    }

    Fields staStatus() const noexcept override {
        return {.sta_recovery_outcome = staOutcome_ ? static_cast<uint32_t>(*staOutcome_) : 0,
                .sta_uplink_changed = staChanged_ ? (*staChanged_ ? 2u : 1u) : 0};
    }

    void abortSta() override {
        if (intent_) release();
    }

    void joinSta(const Fields& request, Operation& operation, Fields& result) override {
        staOutcome_.reset();
        staChanged_ = false;
        result = connectStation(request, operation);
    }

    void scan(const Fields& request, Operation& operation) override {
        clearUplink();
        if (request.ssid.len) {
            snapshotUplink();
            PreserveOperation checked(operation, [&] { verifyGcUplink(); });
            try {
                const auto selected = selectGc(request, checked);
                const auto aep = buffer<pt_wfd_aep>(to_string(selected.Id()));
                operation.found({.aep = aep});
                discovery_ = Discovery{request.ssid, request.remote, request.frequency_mhz, aep};
            } catch (...) {
                clearUplink();
                throw;
            }
            return;
        }
        for (const auto& [id, device] : scanGc(operation)) {
            const auto encoded = to_string(hstring(id));
            if (encoded.empty() || encoded.size() > sizeof(pt_wfd_aep::data) ||
                encoded.find('\0') != std::string::npos) continue;
            const auto name = to_string(device.Name());
            Fields fields{.aep = buffer<pt_wfd_aep>(encoded)};
            if (name.size() <= sizeof(pt_wfd_name::data) && name.find('\0') == std::string::npos)
                fields.name = buffer<pt_wfd_name>(name);
            operation.found(fields);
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

    std::set<DeviceAddress> bssAddresses(std::span<const uint8_t> ssid, uint32_t mhz, uint64_t freshSince) {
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
        for (DWORD i = 0; i < list->dwNumberOfItems; ++i) {
            const auto& item = list->wlanBssEntries[i];
            if (item.ulChCenterFrequency != mhz * 1000 ||
                item.dot11Ssid.uSSIDLength != ssid.size() ||
                !std::ranges::equal(ssid, std::span(item.dot11Ssid.ucSSID).first(ssid.size()))) continue;
            if (item.ullHostTimestamp < freshSince) continue;
            const auto position = entriesOffset + sizeof(WLAN_BSS_ENTRY) * size_t(i);
            if (item.ulIeOffset > list->dwTotalSize - position) throw gcError(Endpoint, CorrelationMissing);
            const auto offset = position + item.ulIeOffset;
            if (offset < tableEnd || item.ulIeSize > list->dwTotalSize - offset)
                throw gcError(Endpoint, CorrelationMissing);
            const auto ies = parseDiscovery(std::span(bytes + offset, item.ulIeSize));
            if (!ies) throw gcError(Endpoint, CorrelationMissing);
            if (ies->address && (!ies->groupSsid || std::ranges::equal(*ies->groupSsid, ssid)) &&
                (!ies->frequency || ies->frequency == mhz)) matches.insert(*ies->address);
        }
        return matches;
    }

    DeviceInformation selectGc(const Fields& request, Operation& operation) {
        if (request.aep.len) {
            const auto target = to_hstring(text(request.aep));
            auto found = scanGc(operation, std::wstring(target));
            if (found.size() != 1) throw gcError(Endpoint, CorrelationMissing);
            return found.at(std::wstring(target));
        }
        const auto ssid = bytes(request.ssid);
        const auto mhz = request.frequency_mhz;
        DOT11_SSID dot11Ssid{};
        dot11Ssid.uSSIDLength = static_cast<ULONG>(ssid.size());
        std::ranges::copy(ssid, dot11Ssid.ucSSID);
        FILETIME now{};
        GetSystemTimeAsFileTime(&now);
        const auto timestamp = (uint64_t(now.dwHighDateTime) << 32) | now.dwLowDateTime;
        const auto freshSince = timestamp - 20'000'000; // Two seconds in FILETIME units.
        const auto discoveryEnd = operation.deadline() - 150ms;
        for (unsigned attempt = 1; attempt <= 2 && Clock::now() < discoveryEnd; ++attempt) {
            operation.checkpoint();
            std::map<std::wstring, DeviceAddress> endpoints;
            std::set<DeviceAddress> observed;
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
                if (ies->address == mac && ies->groupSsid && std::ranges::equal(*ies->groupSsid, ssid) &&
                    ies->frequency == mhz) observed.insert(*mac);
            }
            auto retryAfter = Clock::now();
            if (!endpoints.empty() && observed.empty() && retryAfter < discoveryEnd) {
                operation.checkpoint();
                const auto scanSsid = attempt == 1 ? &dot11Ssid : nullptr;
                const bool scanRequested = WlanScan(wlan_.value, &guid_, scanSsid, nullptr, nullptr) == ERROR_SUCCESS;
                const auto requestedAt = Clock::now();
                const auto pollEnd = std::min(discoveryEnd, requestedAt + (scanRequested ? 5500ms : 0ms));
                // Let an accepted WLAN scan use its window before restarting WFD discovery.
                if (scanRequested) retryAfter = pollEnd;
                for (;;) {
                    operation.checkpoint();
                    if (Clock::now() >= discoveryEnd) break;
                    observed = bssAddresses(ssid, mhz, freshSince);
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
                if (attempt == 2 || error.status != Endpoint || error.domain != 6 || error.native != CorrelationMissing)
                    throw;
            }
            while (Clock::now() < retryAfter) {
                operation.checkpoint();
                std::this_thread::sleep_until(std::min(retryAfter, Clock::now() + 250ms));
            }
        }
        operation.checkpoint();
        throw gcError(Endpoint, CorrelationMissing);
    }

public:
    void refresh() override {
        if (address_ && !intent_ && !publisher_ && !device_) throw Error{GroupLost};
        if (intent_ && address_) verifyStation();
        if (publisher_) {
            if (publisher_.Status() != WiFiDirectAdvertisementPublisherStatus::Started ||
                !addressPresent() ||
                (groupFrequency_ && groupFrequency(*address_) != groupFrequency_)) throw Error{GroupLost};
            verifyGcUplink();
            serviceClients();
        }
        if (device_) {
            if (device_.ConnectionStatus() != WiFiDirectConnectionStatus::Connected ||
                !addressPresent() || !gcEndpointPresent() ||
                (groupFrequency_ && gcFrequency(*address_) != groupFrequency_)) throw Error{GroupLost};
            verifyGcUplink();
        }
    }

    void close() override {
        if (intent_ || address_ || inbox_ || listener_ || publisher_ || clients_ || device_ ||
            pendingPair_ || pendingDevice_ || gcSsid_.len || notification_)
            release();
    }

    void release() override {
        std::exception_ptr failure;
        const auto attempt = [&](auto&& step) {
            try { step(); }
            catch (...) { if (!failure) failure = std::current_exception(); }
        };
        const bool verify = (address_ && !intent_) || gcSsid_.len;
        if (inbox_) {
            std::lock_guard lock(inbox_->mutex);
            inbox_->closed = true;
        }
        if (listener_) attempt([&] { listener_.ConnectionRequested(requestToken_); });
        listener_ = nullptr;
        if (publisher_) attempt([&] { publisher_.Stop(); });
        publisher_ = nullptr;
        inbox_.reset();
        if (clients_) {
            attempt([&] { clients_->close([](const auto& operation) { operation.Cancel(); }); });
            clients_.reset();
        }
        if (auto device = std::exchange(device_, WiFiDirectDevice{nullptr})) attempt([&] { device.Close(); });
        const auto cancel = [](const auto& pending) {
            const auto deadline = Clock::now() + cleanupBudget;
            quiescePairing([&] { return pending.Status() == AsyncStatus::Started; },
                [&] { pending.Cancel(); }, [&] {
                    std::this_thread::sleep_for(20ms);
                    return Clock::now() < deadline;
                });
        };
        if (auto pairing = std::exchange(pendingPair_, nullptr))
            attempt([&] { cancel(pairing); });
        if (auto device = std::exchange(pendingDevice_, nullptr)) attempt([&] {
            cancel(device);
            if (device.Status() == AsyncStatus::Completed) {
                if (const auto late = device.GetResults()) late.Close();
            }
        });
        if (intent_) {
            attempt([&] {
                const auto outcome = restoreStation(*intent_);
                journal_.clear();
                staOutcome_ = outcome;
                intent_.reset();
            });
            if (intent_ && !staOutcome_) staOutcome_ = StaOutcome::RecoveryPending;
        }
        // Busy recovery is retried by the driver. The pending request, its
        // notification and the original station evidence must survive intact.
        if (intent_) std::rethrow_exception(failure);
        attempt([&] { stopNotification(); });
        if (gcSsid_.len && address_) attempt([&] {
            const auto deadline = Clock::now() + cleanupBudget;
            while (addressPresent()) {
                if (Clock::now() >= deadline) throw Error{Timeout};
                std::this_thread::sleep_for(50ms);
            }
        });
        address_.reset();
        remote_.clear();
        gcSsid_ = {};
        groupFrequency_ = 0;
        staDefaults_.clear();
        staBssid_.reset();
        staRequestInFlight_ = false;
        if (verify) attempt([&] { verifyGcUplink(); });
        clearUplink();
        if (failure) std::rethrow_exception(failure);
    }

private:
    template<class T>
    WlanData<T> query(const GUID& guid, WLAN_INTF_OPCODE opcode, bool optional = false) {
        DWORD size = 0;
        PVOID data = nullptr;
        const auto status = WlanQueryInterface(wlan_.value, &guid, opcode, nullptr, &size, &data, nullptr);
        WlanData<T> value(static_cast<T*>(data), WlanFreeMemory);
        if (status == ERROR_SUCCESS && value && size >= sizeof(T)) return value;
        if (optional || (opcode == wlan_intf_opcode_current_connection &&
            (status == ERROR_INVALID_STATE || status == ERROR_NOT_FOUND))) return {nullptr, WlanFreeMemory};
        throw osError(status == ERROR_SUCCESS ? ERROR_INVALID_DATA : status);
    }

    WlanData<WLAN_CONNECTION_ATTRIBUTES> currentSta() {
        return query<WLAN_CONNECTION_ATTRIBUTES>(guid_, wlan_intf_opcode_current_connection);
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
        MIB_IF_ROW2 row{};
        row.InterfaceLuid = luid_;
        if (expectedLuid != luid_.Value || GetIfEntry2(&row) != NO_ERROR ||
            row.InterfaceIndex != index_ || !IsEqualGUID(row.InterfaceGuid, guid_) ||
            !row.InterfaceAndOperStatusFlags.HardwareInterface) throw staError(Interface, StaAdapterChanged);
    }

    WLAN_INTERFACE_STATE staInterfaceState() {
        return *query<WLAN_INTERFACE_STATE>(guid_, wlan_intf_opcode_interface_state);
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

    std::pair<Intent, StaAdmission> admitStation(bool allowDisruption) {
        verifyStaIdentity(luid_.Value);
        try {
            if (journal_.read()) throw staError(Approval, StaPendingJournal);
        } catch (...) {
            staOutcome_ = StaOutcome::RecoveryPending;
            throw;
        }
        Intent intent{IntentType::Sta, {}, {}, {}, {}, Phase::Prepared, StrictStaIntent{luid_.Value, {}, {}, false}};
        const auto state = staInterfaceState();
        const auto now = currentSta();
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

    bool stationTarget(const Intent& intent, const WLAN_CONNECTION_ATTRIBUTES& now) {
        const auto& security = now.wlanSecurityAttributes;
        return now.isState == wlan_interface_state_connected &&
            now.wlanConnectionMode == wlan_connection_mode_temporary_profile &&
            now.wlanAssociationAttributes.dot11BssType == dot11_BSS_type_infrastructure &&
            staProfileName(now) == intent.target && staSsid(now) == intent.identity &&
            security.bSecurityEnabled && !security.bOneXEnabled && security.dot11AuthAlgorithm == DOT11_AUTH_ALGO_RSNA_PSK &&
            security.dot11CipherAlgorithm == DOT11_CIPHER_ALGO_CCMP;
    }

    StaConnection stationConnection(const Intent& intent) {
        verifyStaIdentity(intent.strict ? intent.strict->luid : luid_.Value);
        const auto state = staInterfaceState();
        const auto now = currentSta();
        if (state == wlan_interface_state_disconnected && !now) return StaConnection::Disconnected;
        if (state != wlan_interface_state_connected || !now || now->isState != wlan_interface_state_connected)
            return StaConnection::Unknown;
        const auto name = staProfileName(*now);
        if (name == intent.target) return stationTarget(intent, *now) ? StaConnection::Owned : StaConnection::Unknown;
        if (!intent.previous.empty() && name == intent.previous &&
            persistentProfile(now->wlanConnectionMode) && (!intent.strict || staSsid(*now) == intent.strict->previousSsid))
            return StaConnection::Original;
        return StaConnection::Other;
    }

    bool originalProfileMatches(const Intent& intent) {
        if (intent.previous.empty()) return false;
        const auto hash = savedProfileFingerprint(intent.previous);
        return hash && (!intent.strict || *hash == intent.strict->previousFingerprint);
    }

    void watchStation(const Intent& intent) {
        if (notification_) return;
        notification_ = intent.strict
            ? std::make_unique<ConnectNotification>(guid_, intent.target, unhex(intent.identity),
                intent.previous, unhex(intent.strict->previousSsid))
            : std::make_unique<ConnectNotification>(guid_, intent.target);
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
        if (intent.strict && foreignStaSwitch()) recordPhase(intent, Phase::Relinquishing, staChanged_);
        return intent.phase == Phase::Relinquishing;
    }

    void recordPhase(Intent& intent, Phase phase, std::optional<bool> changed) {
        if (intent.phase == phase && (!intent.strict || intent.strict->uplinkChanged == changed)) return;
        auto next = intent;
        next.phase = phase;
        if (next.strict) next.strict->uplinkChanged = changed;
        journal_.write(next);
        intent = std::move(next);
        staChanged_ = changed;
    }

    StaOutcome restoreStation(Intent& intent) {
        staOutcome_.reset();
        staChanged_ = intent.strict ? intent.strict->uplinkChanged : std::nullopt;
        watchStation(intent);
        auto deadline = Clock::now() + cleanupBudget;
        auto last = StaConnection::Unknown;
        auto since = Clock::now();
        unsigned issued = 0;
        for (;;) {
            const auto current = stationConnection(intent);
            if (current != last) { last = current; since = Clock::now(); }
            if (intent.phase == Phase::Submitted) {
                const auto reason = notification_->read();
                if (current == StaConnection::Owned || (reason && *reason == WLAN_REASON_CODE_SUCCESS))
                    recordPhase(intent, Phase::Owned, !intent.previous.empty());
                else if (reason) recordPhase(intent, Phase::Rejected, staChanged_);
            }
            const bool pending = intent.phase == Phase::Submitted;
            const bool settled = (!pending || !staRequestInFlight_) && Clock::now() - since >= (pending ? 3s : 450ms);
            const bool original = (current == StaConnection::Original || current == StaConnection::Owned ||
                (settled && current == StaConnection::Disconnected)) && originalProfileMatches(intent);
            const auto action = staAction(intent, current, recordForeignStaSwitch(intent), settled, original);
            if (action == StaAction::UserOverride) return StaOutcome::UserOverride;
            if (action == StaAction::Complete)
                return intent.previous.empty() ? StaOutcome::PreviouslyDisconnected : StaOutcome::Restored;
            if ((!issued && action != StaAction::Wait) ||
                retryStationRestore(action, current, intent.strict.has_value(), issued, Clock::now() - since)) {
                if (action == StaAction::MissingProfile) {
                    staOutcome_ = StaOutcome::RestoreFailed;
                    throw staError(Approval, StaOriginalUnsafe);
                }
                // An owned record already proves we may restore this adapter.
                // Recheck after disk and profile reads in case the user switched networks.
                if (intent.phase != Phase::Owned) recordPhase(intent, Phase::Restoring, !intent.previous.empty());
                if ((action == StaAction::Restore && !originalProfileMatches(intent)) ||
                    stationConnection(intent) != current || recordForeignStaSwitch(intent))
                    throw staError(Busy, StaRestorationUnconfirmed);
                WLAN_CONNECTION_PARAMETERS restore{};
                restore.wlanConnectionMode = wlan_connection_mode_profile;
                restore.strProfile = intent.previous.c_str();
                restore.dot11BssType = dot11_BSS_type_infrastructure;
                const auto status = action == StaAction::Disconnect
                    ? WlanDisconnect(wlan_.value, &guid_, nullptr)
                    : WlanConnect(wlan_.value, &guid_, &restore, nullptr);
                if (status != ERROR_SUCCESS) {
                    staOutcome_ = StaOutcome::RestoreFailed;
                    throw osError(status);
                }
                if (++issued == 1) deadline = Clock::now() + cleanupBudget;
                since = Clock::now();
            }
            if (Clock::now() >= deadline) {
                if (issued) staOutcome_ = StaOutcome::RestoreFailed;
                throw staError(issued ? Timeout : Busy, StaRestorationUnconfirmed);
            }
            std::this_thread::sleep_for(50ms);
        }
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

    std::optional<Fields> stationAddress(const WLAN_CONNECTION_ATTRIBUTES& now, const AddressCreations& baseline,
                                             std::span<const uint8_t> expectedPeer, ULONG frequency) {
        const auto creations = selectedAddressCreations();
        std::optional<InterfaceAddress> selected;
        for (const auto& local : interfaceAddresses()) {
            if (local.luid.Value != luid_.Value || local.index != index_ || local.ip.size() != 4 ||
                !local.fromDhcp || !local.leaseLifetime) continue;
            const auto old = baseline.find(local.ip), newer = creations.find(local.ip);
            if (newer == creations.end() || !staFreshAddress(old == baseline.end() ? std::nullopt :
                std::optional{old->second}, newer->second)) continue;
            if (!expectedPeer.empty() && (!std::ranges::equal(local.dhcpServer, expectedPeer) ||
                !strictDirectRoute(local, local.dhcpServer))) continue;
            if (selected) throw staError(Endpoint, StaRouteChanged);
            selected = local;
        }
        if (!selected) return {};
        if (expectedPeer.empty()) {
            address_ = *selected;
            return endpoints(*selected);
        }
        if (const auto currentFrequency = groupFrequency(*selected); currentFrequency && currentFrequency != frequency)
            throw staError(Endpoint, StaFrequencyMismatch);
        const auto confirmed = currentSta();
        if (!confirmed || !stationTarget(*intent_, *confirmed) || foreignStaSwitch() ||
            !std::ranges::equal(confirmed->wlanAssociationAttributes.dot11Bssid, now.wlanAssociationAttributes.dot11Bssid))
            throw staError(Endpoint, StaTargetChanged);
        verifyStaIdentity(luid_.Value);
        auto fields = endpoints(*selected);
        if (!std::ranges::equal(fields.guid, canonicalGuid(guid_))) throw staError(Interface, StaAdapterChanged);
        address_ = *selected;
        remote_ = selected->dhcpServer;
        groupFrequency_ = frequency;
        staBssid_.emplace();
        std::ranges::copy(now.wlanAssociationAttributes.dot11Bssid, staBssid_->begin());
        fields.remote = buffer<pt_wfd_address>(remote_);
        fields.frequency_mhz = frequency;
        return fields;
    }

    void verifyStation() {
        verifyStaIdentity(luid_.Value);
        const auto now = currentSta();
        if (!now || !stationTarget(*intent_, *now) || foreignStaSwitch())
            throw staError(GroupLost, StaTargetChanged);
        if (!intent_->strict) {
            if (!addressPresent()) throw Error{GroupLost};
            return;
        }
        if (!std::ranges::equal(now->wlanAssociationAttributes.dot11Bssid, *staBssid_))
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

    Fields connectStation(const Fields& request, Operation& operation) {
        // A plain STA join has already been authorized by the host. A handoff
        // carries an explicit disruption decision and a peer address to prove.
        const bool handoff = request.remote.len != 0;
        auto [intent, admission] = admitStation(!handoff || request.sta_allow_disruption != 0);
        if (!handoff) intent.strict.reset();
        intent.operation = nonce();
        intent.target = temporaryProfilePrefix + intent.operation;
        intent.identity = hex(bytes(request.ssid));
        const bool wasAssociated = admission == StaAdmission::Associated;
        const auto originalAddresses = selectedAddressCreations();
        if (handoff) staDefaults_ = strictDefaultRoutes(wasAssociated);
        operation.checkpoint();
        intent_ = std::move(intent);
        watchStation(*intent_);
        auto profile = temporaryProfile(*intent_, text(request.pass));
        const auto wipe = [size = profile.size()](wchar_t* value) { SecureZeroMemory(value, size * sizeof(wchar_t)); };
        std::unique_ptr<wchar_t, decltype(wipe)> clearProfile(profile.data(), wipe);
        operation.checkpoint();
        recordPhase(*intent_, Phase::Submitted, wasAssociated ? std::nullopt : std::optional{false});
        try {
            const auto expected = wasAssociated ? StaConnection::Original : StaConnection::Disconnected;
            if ((wasAssociated && !originalProfileMatches(*intent_)) || foreignStaSwitch() ||
                stationConnection(*intent_) != expected || (handoff && strictDefaultRoutes(wasAssociated) != staDefaults_))
                throw staError(Approval, StaTargetChanged);
            operation.checkpoint();
            WLAN_CONNECTION_PARAMETERS connection{};
            connection.wlanConnectionMode = wlan_connection_mode_temporary_profile;
            connection.strProfile = profile.c_str();
            connection.dot11BssType = dot11_BSS_type_infrastructure;
            const auto status = WlanConnect(wlan_.value, &guid_, &connection, nullptr);
            if (status != ERROR_SUCCESS) throw osError(status);
        } catch (...) {
            recordPhase(*intent_, Phase::Prepared, false);
            throw;
        }
        clearProfile.reset();
        staRequestInFlight_ = true;
        const auto expectedFrequency = request.frequency_mhz;
        const auto expectedPeer = bytes(request.remote);
        auto lastScan = Clock::time_point{};
        for (;;) {
            operation.checkpoint();
            verifyStaIdentity(luid_.Value);
            if (foreignStaSwitch()) throw staError(Unreachable, StaTargetChanged);
            if (handoff && strictDefaultRoutes(wasAssociated) != staDefaults_) throw staError(Endpoint, StaRouteChanged);
            const auto reason = notification_->read();
            if (reason && *reason != WLAN_REASON_CODE_SUCCESS) {
                recordPhase(*intent_, Phase::Rejected, staChanged_);
                throw Error{handoff ? Auth : Unreachable, 3, *reason};
            }
            const auto now = currentSta();
            if (now && stationTarget(*intent_, *now)) {
                recordPhase(*intent_, Phase::Owned, wasAssociated);
                if (reason) {
                    const auto frequency = handoff ? connectionBssFrequency(guid_, *now) : 0;
                    if (!handoff || frequency) {
                        if (frequency != expectedFrequency) throw staError(Endpoint, StaFrequencyMismatch);
                        if (auto fields = stationAddress(*now, originalAddresses, expectedPeer, frequency))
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

    void stopNotification() {
        if (!notification_) return;
        const auto status = WlanRegisterNotification(wlan_.value, WLAN_NOTIFICATION_SOURCE_NONE, TRUE,
                                                      nullptr, nullptr, nullptr, nullptr);
        if (status != ERROR_SUCCESS) throw osError(status);
        notification_.reset();
    }

    ULONG groupFrequency(const InterfaceAddress& address) {
        GUID groupGuid{};
        if (ConvertInterfaceLuidToGuid(&address.luid, &groupGuid) != NO_ERROR) return 0;
        const auto channel = query<ULONG>(groupGuid, wlan_intf_opcode_channel_number, true);
        return channel ? legacyGroupFrequency(*channel) : 0;
    }

    ULONG gcFrequency(const InterfaceAddress& address) {
        if (const auto frequency = groupFrequency(address)) return frequency;
        // Some drivers expose connection details without the channel opcode. Use
        // its exact SSID and BSSID to constrain a current BSS observation on the
        // same group port. The BSSID is only compared with another BSSID.
        GUID groupGuid{};
        if (!gcSsid_.len || ConvertInterfaceLuidToGuid(&address.luid, &groupGuid) != NO_ERROR) return 0;
        const auto current = query<WLAN_CONNECTION_ATTRIBUTES>(groupGuid, wlan_intf_opcode_current_connection, true);
        if (!current || current->isState != wlan_interface_state_connected) return 0;
        const auto& ssid = current->wlanAssociationAttributes.dot11Ssid;
        if (ssid.uSSIDLength != gcSsid_.len ||
            !std::ranges::equal(std::span(ssid.ucSSID).first(gcSsid_.len), bytes(gcSsid_))) return 0;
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
        if (const auto current = currentSta()) originalUplink_ = *current;
        originalAddresses_ = uplinkAddresses();
        verifyGcUplink();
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

    void startAp(Operation& operation, Fields& fields) override {
        snapshotUplink();
        const auto existing = interfaceAddresses();
        const auto ssid = L"DIRECT-PC-" + nonce().substr(0, 16);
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
                    fields = endpoints(*selected);
                    groupFrequency_ = groupFrequency(*selected);
                    fields.frequency_mhz = groupFrequency_;
                    fields.ssid = buffer<pt_wfd_ssid>(to_string(ssid));
                    setBuffer(fields.pass, pass);
                    return;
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

    void joinGc(const Fields& fields, Operation& rawOperation, Fields& result) override {
        if (fields.ssid.len) {
            const auto discovery = std::exchange(discovery_, std::nullopt);
            if (!discovery || !std::ranges::equal(bytes(fields.ssid), bytes(discovery->ssid)) ||
                !std::ranges::equal(bytes(fields.remote), bytes(discovery->remote)) ||
                fields.frequency_mhz != discovery->frequency || text(fields.aep) != text(discovery->aep))
                throw gcError(Endpoint, CorrelationMissing);
            gcSsid_ = fields.ssid;
        } else {
            snapshotUplink();
        }
        PreserveOperation operation(rawOperation, [&] { verifyGcUplink(); });
        const auto selected = selectGc(fields, operation);
        const auto target = selected.Id();
        const auto aep = buffer<pt_wfd_aep>(to_string(target));
        const WiFiDirectConnectionParameters parameters;
        parameters.GroupOwnerIntent(0);
        parameters.PreferredPairingProcedure(WiFiDirectPairingProcedure::Invitation);
        operation.checkpoint();
        const auto alreadyPaired = selected.Pairing().IsPaired();
        if (!alreadyPaired) {
            if (!selected.Pairing().CanPair()) throw Error{Approval};
            if (gcSsid_.len) operation.checkpoint();
            if (fields.system_pairing) {
                pendingPair_ = selected.Pairing().PairAsync(DevicePairingProtectionLevel::Default, parameters);
                const auto status = await(pendingPair_, operation).Status();
                pendingPair_ = nullptr;
                if (status == DevicePairingResultStatus::Failed) {
                    if (gcSsid_.len) operation.checkpoint();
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
        if (gcSsid_.len) operation.checkpoint();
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
                const auto adapterGuid = adapter ? std::optional{canonicalGuid(adapter.NetworkAdapterId())} : std::nullopt;
                selector.consider(candidates, local, remote, [&](const auto& candidate) {
                    return followsGroupAdapter(candidate);
                }, adapterGuid, interfaceGuid);
            }
            const auto now = Clock::now();
            if (auto endpoint = selector.result(now >= endpointDeadline, !gcSsid_.len && now >= ipv6Ready)) {
                const auto& local = endpoint->local;
                if (local.luid.Value == luid_.Value || !local.index || local.index == index_ ||
                    originalAddresses_.contains(local.ip))
                    throw Error{Interface};
                address_ = local;
                remote_ = endpoint->remote;
                if (gcSsid_.len && !std::ranges::equal(remote_, bytes(fields.remote)))
                    throw gcError(Endpoint, RemoteMismatch);
                if (gcSsid_.len) {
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
                    if (groupFrequency_ != fields.frequency_mhz) throw gcError(Endpoint, FrequencyMismatch);
                }
                operation.checkpoint();
                result = endpoints(local);
                result.remote = buffer<pt_wfd_address>(remote_);
                result.frequency_mhz = groupFrequency_;
                return;
            }
            std::this_thread::sleep_for(50ms);
        }
    }

    void connectGc(const hstring& target, const WiFiDirectConnectionParameters& parameters,
                   Operation& operation) {
        operation.checkpoint();
        pendingDevice_ = WiFiDirectDevice::FromIdAsync(target, parameters);
        device_ = await(pendingDevice_, operation);
        pendingDevice_ = nullptr;
    }

    bool uplinkUnchanged() {
        const auto current = currentSta();
        if (!originalUplink_ || !current) return !originalUplink_ && !current;
        const auto& expected = originalUplink_->wlanAssociationAttributes;
        const auto& actual = current->wlanAssociationAttributes;
        return originalUplink_->isState == current->isState &&
            originalUplink_->wlanConnectionMode == current->wlanConnectionMode &&
            staProfileName(*originalUplink_) == staProfileName(*current) &&
            staSsid(*originalUplink_) == staSsid(*current) &&
            std::ranges::equal(expected.dot11Bssid, actual.dot11Bssid);
    }

    static bool checkPairResult(DevicePairingResultStatus status) {
        if (status != DevicePairingResultStatus::Paired && status != DevicePairingResultStatus::AlreadyPaired)
            throw Error{Auth, 4, static_cast<uint32_t>(status)};
        return true;
    }

    void pairGc(const DeviceInformation& selected, Operation& operation, const pt_wfd_aep& aep,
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

    static void replyToPairing(Operation& operation, const pt_wfd_aep& aep, const DevicePairingRequestedEventArgs& args) {
        const auto kind = args.PairingKind();
        const uint32_t code = kind == DevicePairingKinds::ConfirmOnly ? 1 :
            kind == DevicePairingKinds::DisplayPin ? 2 : kind == DevicePairingKinds::ProvidePin ? 3 : 0;
        if (!code) throw Error{Unsupported};
        Fields fields{.pair_kind = code, .aep = aep};
        pt_wfd_pin answer{};
        struct ClearPins {
            pt_wfd_pin& display;
            pt_wfd_pin& answer;
            ~ClearPins() {
                SecureZeroMemory(&display, sizeof(display));
                SecureZeroMemory(&answer, sizeof(answer));
            }
        } clear{fields.pin, answer};
        if (code == 2) {
            const auto pin = args.Pin();
            const std::wstring_view digits(pin);
            if (digits.size() < 4 || digits.size() > std::size(fields.pin.data) ||
                !std::ranges::all_of(digits, [](wchar_t ch) { return ch >= L'0' && ch <= L'9'; }))
                throw Error{Auth};
            setBuffer(fields.pin, digits);
        }
        if (!operation.pair(fields, answer)) throw Error{Denied};
        if (code == 3) args.Accept(to_hstring(text(answer)));
        else args.Accept();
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
    std::optional<Intent> intent_;
    std::optional<InterfaceAddress> address_;
    ULONG groupFrequency_ = 0;
    Address remote_;
    pt_wfd_ssid gcSsid_{};
    struct Discovery {
        pt_wfd_ssid ssid;
        pt_wfd_address remote;
        uint32_t frequency;
        pt_wfd_aep aep;
    };
    std::optional<Discovery> discovery_;
    DefaultRoutes originalDefaults_;
    DefaultRoutes staDefaults_;
    std::optional<std::array<uint8_t, 6>> staBssid_;
    std::optional<StaOutcome> staOutcome_;
    std::optional<bool> staChanged_;
    bool staRequestInFlight_ = false;
    std::set<Address> originalAddresses_;
    std::optional<WLAN_CONNECTION_ATTRIBUTES> originalUplink_;
    std::shared_ptr<PlatformInbox> inbox_;
    WiFiDirectAdvertisementPublisher publisher_{nullptr};
    WiFiDirectConnectionListener listener_{nullptr};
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
}
