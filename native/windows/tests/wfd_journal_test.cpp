#include <iostream>
#include <stdexcept>

// Exercise the private journal without exporting test hooks from the DLL.
#include "../pt_wfd_platform.cpp"

namespace pt {
void verifyExplicitOwner(const std::wstring& sid) {
    PrivateSecurity security(sid);
    PSID owner = nullptr;
    BOOL defaulted = FALSE;
    if (!GetSecurityDescriptorOwner(security.attributes.lpSecurityDescriptor, &owner, &defaulted) ||
        !owner || defaulted)
        throw std::runtime_error("Journal security descriptor has no explicit owner");
    PWSTR name = nullptr;
    if (!ConvertSidToStringSidW(owner, &name)) throw osError(GetLastError());
    const std::unique_ptr<wchar_t, decltype(&LocalFree)> guard(name, LocalFree);
    if (sid != name) throw std::runtime_error("Journal owner differs from the current user");
}

void verifyJournal() {
    const auto sid = userSid();
    verifyExplicitOwner(sid);
    const auto key = nonce();
    const auto root = std::filesystem::current_path();
    const auto path = root / L"peer-connection-wireless" / (key + L".state");
    Journal first(key, sid, root);
    try {
        Journal wrongUser(key, L"S-1-1-0", root);
        throw Error{Internal};
    } catch (const Error& error) {
        if (error.native != ERROR_ACCESS_DENIED) throw;
    }
    Intent intent{IntentType::Sta, nonce(), L"saved-profile", L"temporary-name", L"444952454354",
                  Phase::Prepared};
    first.write(intent);
    auto latest = intent;
    latest.phase = Phase::Submitted;
    // Hold the destination open without FILE_SHARE_DELETE so the OS rejects replacement.
    try {
        Handle lock{CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr)};
        if (lock.value == INVALID_HANDLE_VALUE) throw Error{Internal};
        first.write(latest);
        throw Error{Internal};
    } catch (const Error& error) {
        if (error.native != ERROR_SHARING_VIOLATION && error.native != ERROR_ACCESS_DENIED) throw;
    }
    Journal reopened(key, sid, root);
    const auto before = reopened.read();
    if (!before || before->phase != Phase::Prepared || before->operation != intent.operation) throw Error{Internal};
    reopened.write(latest);
    const auto after = Journal(key, sid, root).read();
    if (!after || after->phase != Phase::Submitted || after->previous != L"saved-profile") throw Error{Internal};
    Intent gc{IntentType::Gc, nonce(), {}, L"authorized-AEP", {}};
    reopened.write(gc);
    const auto loaded = Journal(key, sid, root).read();
    if (!loaded || loaded->type != IntentType::Gc || loaded->target != gc.target) throw Error{Internal};
    // Verify the actual bytes rather than searching an XML/password-free serialization in a fake store.
    auto persisted = [&] {
        Handle input{CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr)};
        std::array<wchar_t, 4096> bytes{};
        DWORD used = 0;
        if (!ReadFile(input.value, bytes.data(), sizeof(bytes), &used, nullptr)) throw Error{Internal};
        return std::wstring(bytes.data(), used / sizeof(wchar_t));
    };
    const auto gcBytes = persisted();
    reopened.write(latest);
    const auto staBytes = persisted();
    const auto operation = nonce();
    Intent strict{IntentType::Sta, operation, L"saved-profile", L"peer-connection-" + operation,
        L"4449524543542d6162", Phase::Owned, StrictStaIntent{801, L"70656572", std::wstring(64, L'a'), true}};
    const std::string testPassword = "test-wireless-passphrase";
    const auto profile = temporaryProfile(strict, testPassword);
    if (profile.find(L"test-wireless-passphrase") == std::wstring::npos) throw Error{Internal};
    reopened.write(strict);
    const auto loadedStrict = Journal(key, sid, root).read();
    if (!loadedStrict || !loadedStrict->strict || loadedStrict->strict->luid != 801 ||
        loadedStrict->strict->previousFingerprint != strict.strict->previousFingerprint ||
        loadedStrict->strict->previousSsid != strict.strict->previousSsid ||
        loadedStrict->strict->uplinkChanged != true || loadedStrict->phase != Phase::Owned)
        throw Error{Internal};
    const auto strictBytes = persisted();
    auto unrelated = strict;
    unrelated.target = L"other-app-" + operation;
    reopened.write(unrelated);
    bool rejected = false;
    try {
        (void)reopened.read();
    } catch (const Error& error) {
        rejected = error.status == Internal;
    }
    if (!rejected) throw Error{Internal};
    strict.strict->uplinkChanged.reset();
    strict.phase = Phase::Relinquishing;
    reopened.write(strict);
    const auto changedUnknown = Journal(key, sid, root).read();
    if (!changedUnknown || !changedUnknown->strict || changedUnknown->strict->uplinkChanged ||
        changedUnknown->phase != Phase::Relinquishing) throw Error{Internal};
    for (const auto& bytes : {gcBytes, staBytes, strictBytes}) {
        for (const auto* forbidden : {L"test-wireless-passphrase", L"872346", L"<WLANProfile", L"<keyMaterial>"})
            if (bytes.find(forbidden) != std::wstring::npos) throw Error{Internal};
    }
    reopened.clear();
    if (Journal(key, sid, root).read()) throw Error{Internal};
}
}

int main() {
    try {
        pt::verifyJournal();
        std::cout << "Production journal reopen, interrupted replacement and cleanup PASS\n";
        return 0;
    } catch (const pt::Error& error) {
        std::cerr << "Production journal verification failed: status=" << error.status
                  << " native=" << error.native << '\n';
        return 1;
    } catch (const std::exception& error) {
        std::cerr << "Production journal verification failed: " << error.what() << '\n';
        return 1;
    } catch (...) {
        std::cerr << "Production journal verification failed\n";
        return 1;
    }
}

