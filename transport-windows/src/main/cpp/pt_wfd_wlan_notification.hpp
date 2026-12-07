#pragma once

#include <windows.h>
#include <wlanapi.h>
#include <atomic>
#include <cstdint>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace pt {
class ConnectNotification {
public:
    ConnectNotification(GUID adapter, std::wstring target) : profile(std::move(target)), adapter_(adapter) {}

    static void WINAPI callback(PWLAN_NOTIFICATION_DATA data, PVOID ctx) {
        if (data) static_cast<ConnectNotification*>(ctx)->record(*data);
    }

    std::optional<uint32_t> read() const {
        const auto reason = reason_.load();
        if (reason == UINT64_MAX) return {};
        return static_cast<uint32_t>(reason);
    }

    const std::wstring profile;

private:
    void record(const WLAN_NOTIFICATION_DATA& data) {
        if (data.NotificationSource != WLAN_NOTIFICATION_SOURCE_ACM ||
            data.NotificationCode != wlan_notification_acm_connection_complete ||
            !IsEqualGUID(adapter_, data.InterfaceGuid) || !data.pData ||
            data.dwDataSize < sizeof(WLAN_CONNECTION_NOTIFICATION_DATA)) return;
        const auto& message = *static_cast<const WLAN_CONNECTION_NOTIFICATION_DATA*>(data.pData);
        const auto name = std::wstring_view(message.strProfileName, std::size(message.strProfileName));
        const auto end = name.find(L'\0');
        if (end == std::wstring_view::npos || name.substr(0, end) != profile) return;
        auto expected = UINT64_MAX;
        reason_.compare_exchange_strong(expected, message.wlanReasonCode);
    }

    const GUID adapter_;
    std::atomic<uint64_t> reason_{UINT64_MAX};
};
}
