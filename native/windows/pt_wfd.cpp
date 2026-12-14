#include "pt_wfd_platform.hpp"

#include <windows.h>
#include <roapi.h>
#include <winrt/base.h>
#include <functional>
#include <utility>

namespace pt {
namespace {
struct Apartment {
    Apartment() {
        const auto result = RoInitialize(RO_INIT_MULTITHREADED);
        if (FAILED(result)) throw Error{Internal, 2, static_cast<uint32_t>(result)};
    }
    ~Apartment() { RoUninitialize(); }
};

struct AdapterHandle {
    Apartment apartment;
    const DWORD thread = GetCurrentThreadId();
    std::unique_ptr<Platform> platform;

    explicit AdapterHandle(const Adapter& adapter) : platform(openPlatform(adapter)) {}
};

AdapterHandle& onOwnerThread(void* raw) {
    auto* handle = static_cast<AdapterHandle*>(raw);
    if (!handle || handle->thread != GetCurrentThreadId()) throw Error{Format};
    return *handle;
}

template<class Call> Status boundary(Call call, Fields* out = nullptr) noexcept {
    Error failure{Internal};
    try {
        call();
        return Ok;
    } catch (const Error& error) {
        failure = error;
    } catch (const winrt::hresult_error& error) {
        const auto hr = error.code().value;
        failure = {hr == E_ACCESSDENIED ? Denied : Internal, 2, static_cast<uint32_t>(hr)};
    } catch (...) {}
    if (out) {
        SecureZeroMemory(out, sizeof(*out));
        out->error_domain = failure.domain;
        if (failure.domain) out->error_value = failure.native;
    }
    return failure.status;
}

template<class Call> Status invoke(void* raw, Fields* out, Call call, bool reportSta = false) {
    if (!out) return Format;
    *out = {};
    Platform* platform = nullptr;
    const auto status = boundary([&] {
        platform = onOwnerThread(raw).platform.get();
        call(*platform, *out, reportSta);
    }, out);
    if (platform && reportSta) {
        const auto sta = platform->staStatus();
        out->sta_recovery_outcome = sta.sta_recovery_outcome;
        out->sta_uplink_changed = sta.sta_uplink_changed;
    }
    return status;
}

template<class Member> Status simple(void* raw, Fields* out, Member member, bool reportSta = false) {
    return invoke(raw, out, [member](Platform& platform, Fields&, bool&) {
        (platform.*member)();
    }, reportSta);
}

void require(bool valid) {
    if (!valid) throw Error{Format};
}

bool validPin(const pt_wfd_pin& pin) {
    return pin.len >= 4 && pin.len <= std::size(pin.data) &&
        std::ranges::all_of(bytes(pin), [](uint8_t b) { return b >= '0' && b <= '9'; });
}

void requireCallbackSuccess(int32_t status) {
    switch (status) {
        case Ok: return;
        case Timeout: case Denied: case Cancelled: throw Error{static_cast<Status>(status)};
        default: throw Error{Format};
    }
}

class CallbackOperation final : public Operation {
public:
    CallbackOperation(const pt_wfd_callbacks& cb, uint32_t remaining)
        : cb_(cb), deadline_(Clock::now() + std::chrono::milliseconds(remaining)) {}

    Clock::time_point deadline() const override { return deadline_; }

    void checkpoint() override {
        requireCallbackSuccess(cb_.check(cb_.user));
        if (Clock::now() >= deadline_) throw Error{Timeout};
    }

    void found(const Fields& fields) override {
        checkpoint();
        require(cb_.found != nullptr);
        requireCallbackSuccess(cb_.found(cb_.user, &fields));
    }

    bool pair(const Fields& ceremony, pt_wfd_pin& pin) override {
        checkpoint();
        if (!cb_.pair) return false;
        pin = {};
        const auto status = cb_.pair(cb_.user, &ceremony, &pin);
        if (status != Ok) {
            SecureZeroMemory(&pin, sizeof(pin));
            if (status == Denied) return false;
            requireCallbackSuccess(status);
        }
        if (ceremony.pair_kind == 3 ? !validPin(pin) : pin.len != 0) {
            SecureZeroMemory(&pin, sizeof(pin));
            throw Error{Format};
        }
        return true;
    }

private:
    const pt_wfd_callbacks& cb_;
    const Clock::time_point deadline_;
};

void validateInput(const Fields& f) {
    require(f.remaining_ms > 0 && f.remaining_ms <= 60000 && f.consent <= 1 &&
        f.system_pairing <= 1 && f.sta_allow_disruption <= 1 &&
        f.ssid.len <= std::size(f.ssid.data) && f.pass.len <= std::size(f.pass.data) &&
        f.aep.len <= std::size(f.aep.data) && f.remote.len <= std::size(f.remote.data) &&
        !f.luid && !f.if_index && !f.modes && !f.error_domain && !f.error_value && !f.pair_kind &&
        !f.sta_recovery_outcome && !f.sta_uplink_changed && !f.sta_association &&
        !f.local.len && !f.name.len && !f.pin.len &&
        std::ranges::none_of(f.guid, [](uint8_t b) { return b != 0; }));
    if (f.pass.len) require(f.pass.len >= 8 && std::ranges::all_of(bytes(f.pass),
        [](uint8_t b) { return b >= 32 && b <= 126; }));
    if (f.aep.len) require(text(f.aep).find('\0') == std::string_view::npos &&
        MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text(f.aep).data(),
            static_cast<int>(f.aep.len), nullptr, 0) != 0);
}

bool directGroup(const Fields& f) {
    return f.ssid.len >= 9 && text(f.ssid).starts_with("DIRECT-") &&
        validGroupFrequency(f.frequency_mhz) && directIpv4(bytes(f.remote));
}

bool noGroup(const Fields& f) { return !f.ssid.len && !f.remote.len && !f.frequency_mhz; }

void requireConsent(const Fields& f) {
    if (!f.consent) throw Error{Approval};
}

template<class Validate, class Call>
Status timed(void* raw, const Fields* in, const pt_wfd_callbacks* cb, Fields* out,
             Validate validate, Call call, bool station = false) {
    bool staNotStarted = false;
    const auto status = invoke(raw, out, [&](Platform& platform, Fields& result, bool& reportSta) {
        require(in && in != out && cb && cb->check);
        validateInput(*in);
        validate(*in);
        staNotStarted = station && in->remote.len;
        CallbackOperation operation(*cb, in->remaining_ms);
        operation.checkpoint();
        reportSta = std::exchange(staNotStarted, false);
        std::invoke(call, platform, *in, operation, result);
        operation.checkpoint();
    });
    if (staNotStarted) out->sta_uplink_changed = 1;
    return status;
}
}
}

using namespace pt;

extern "C" {
uint32_t __cdecl pt_wfd_abi_version() { return abi; }

int32_t __cdecl pt_wfd_open_v3(uint32_t version, const uint8_t adapter_guid[16], void** out) {
    if (!out) return Format;
    *out = nullptr;
    if (version != abi) return Version;
    if (!adapter_guid) return Format;
    Adapter adapter;
    std::copy_n(adapter_guid, adapter.size(), adapter.begin());
    if (std::ranges::all_of(adapter, [](auto b) { return b == 0; })) return Interface;
    return boundary([&] { *out = new AdapterHandle(adapter); });
}

int32_t __cdecl pt_wfd_close_v3(void* raw) {
    return boundary([&] {
        std::unique_ptr<AdapterHandle> handle(&onOwnerThread(raw));
        handle->platform->close();
    });
}

int32_t __cdecl pt_wfd_capabilities(void* raw, pt_wfd_fields* out) {
    return invoke(raw, out, [](Platform& platform, Fields& fields, bool&) {
        fields.modes = platform.capabilities();
    });
}

int32_t __cdecl pt_wfd_recover(void* raw, pt_wfd_fields* out) {
    return simple(raw, out, &Platform::recover);
}

int32_t __cdecl pt_wfd_recover_sta(void* raw, pt_wfd_fields* out) {
    return simple(raw, out, &Platform::recoverSta, true);
}

int32_t __cdecl pt_wfd_refresh(void* raw, pt_wfd_fields* out) {
    return simple(raw, out, &Platform::refresh, true);
}

int32_t __cdecl pt_wfd_release(void* raw, pt_wfd_fields* out) {
    return simple(raw, out, &Platform::release, true);
}

int32_t __cdecl pt_wfd_abort_sta(void* raw, pt_wfd_fields* out) {
    return simple(raw, out, &Platform::abortSta, true);
}

int32_t __cdecl pt_wfd_sta_check(void* raw, uint32_t allow_disruption, pt_wfd_fields* out) {
    return invoke(raw, out, [allow_disruption](Platform& platform, Fields& result, bool& reportSta) {
        require(allow_disruption <= 1);
        reportSta = true;
        result = platform.staCheck(allow_disruption != 0);
    });
}

int32_t __cdecl pt_wfd_scan(void* raw, const pt_wfd_fields* in, const pt_wfd_callbacks* cb, pt_wfd_fields* out) {
    return timed(raw, in, cb, out, [cb](const Fields& f) {
        require(cb->found && !f.pass.len && !f.consent && !f.system_pairing && !f.sta_allow_disruption &&
            (directGroup(f) || (noGroup(f) && !f.aep.len)));
    }, [](Platform& platform, const Fields& f, Operation& op, Fields&) { platform.scan(f, op); });
}

int32_t __cdecl pt_wfd_join_sta(void* raw, const pt_wfd_fields* in, const pt_wfd_callbacks* cb, pt_wfd_fields* out) {
    return timed(raw, in, cb, out, [](const Fields& f) {
        require(f.ssid.len && f.pass.len && !f.aep.len && !f.system_pairing &&
            (directGroup(f) || (!f.remote.len && !f.frequency_mhz && !f.sta_allow_disruption)));
        requireConsent(f);
    }, &Platform::joinSta, true);
}

int32_t __cdecl pt_wfd_start_ap(void* raw, const pt_wfd_fields* in, const pt_wfd_callbacks* cb, pt_wfd_fields* out) {
    return timed(raw, in, cb, out, [](const Fields& f) {
        require(noGroup(f) && !f.pass.len && !f.aep.len && !f.system_pairing && !f.sta_allow_disruption);
        requireConsent(f);
    }, [](Platform& platform, const Fields&, Operation& op, Fields& result) { platform.startAp(op, result); });
}

int32_t __cdecl pt_wfd_join_gc(void* raw, const pt_wfd_fields* in, const pt_wfd_callbacks* cb, pt_wfd_fields* out) {
    return timed(raw, in, cb, out, [](const Fields& f) {
        require(f.aep.len && !f.pass.len && !f.sta_allow_disruption &&
            (noGroup(f) || (directGroup(f) && f.system_pairing)));
        requireConsent(f);
    }, &Platform::joinGc);
}
}
