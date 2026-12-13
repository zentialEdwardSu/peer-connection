#pragma once

#include "pt_wfd_protocol.hpp"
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
    ConnectNotification(GUID adapter, std::wstring target, Bytes targetSsid, std::wstring previous, Bytes previousSsid)
        : profile(std::move(target)), adapter_(adapter), targetSsid_(std::move(targetSsid)),
          previous_(std::move(previous)), previousSsid_(std::move(previousSsid)) {}

    static void WINAPI callback(PWLAN_NOTIFICATION_DATA data, PVOID ctx) {
        if (data) static_cast<ConnectNotification*>(ctx)->record(*data);
    }

    std::optional<uint32_t> read() const {
        const auto reason = reason_.load();
        if (reason == UINT64_MAX) return {};
        return static_cast<uint32_t>(reason);
    }

    void arm() { armed_ = true; }
    bool foreignSwitch() const { return foreignSwitch_; }

    const std::wstring profile;

private:
    void record(const WLAN_NOTIFICATION_DATA& data) {
        if (data.NotificationSource != WLAN_NOTIFICATION_SOURCE_ACM ||
            !IsEqualGUID(adapter_, data.InterfaceGuid) || !data.pData ||
            data.dwDataSize < offsetof(WLAN_CONNECTION_NOTIFICATION_DATA, strProfileXml)) return;
        const bool complete = data.NotificationCode == wlan_notification_acm_connection_complete;
        const bool start = data.NotificationCode == wlan_notification_acm_connection_start;
        if (!complete && (targetSsid_.empty() || !start)) return;
        const auto& message = *static_cast<const WLAN_CONNECTION_NOTIFICATION_DATA*>(data.pData);
        const auto name = std::wstring_view(message.strProfileName, std::size(message.strProfileName));
        const auto end = name.find(L'\0');
        if (end == std::wstring_view::npos) return;
        const auto reported = name.substr(0, end);
        if (!targetSsid_.empty()) {
            if (!armed_) return;
            const auto matchSsid = [&](const Bytes& ssid) {
                return message.dot11Ssid.uSSIDLength == ssid.size() &&
                    std::ranges::equal(std::span(message.dot11Ssid.ucSSID).first(ssid.size()), ssid);
            };
            const bool target = reported == profile && matchSsid(targetSsid_) &&
                message.wlanConnectionMode == wlan_connection_mode_temporary_profile &&
                message.dot11BssType == dot11_BSS_type_infrastructure;
            if (!target) {
                // Windows can reconnect to the original saved profile on its own.
                const bool original = !previous_.empty() && reported == previous_ &&
                    (!message.dot11Ssid.uSSIDLength || matchSsid(previousSsid_));
                if (reported != profile && !original && (start || message.wlanReasonCode == WLAN_REASON_CODE_SUCCESS))
                    foreignSwitch_ = true;
                return;
            }
            if (start) return;
            if (message.wlanReasonCode == WLAN_REASON_CODE_SUCCESS && !message.bSecurityEnabled) return;
        } else if (reported != profile) {
            return;
        }
        auto expected = UINT64_MAX;
        reason_.compare_exchange_strong(expected, message.wlanReasonCode);
    }

    const GUID adapter_;
    const Bytes targetSsid_;
    const std::wstring previous_;
    const Bytes previousSsid_;
    std::atomic<bool> armed_{false};
    std::atomic<bool> foreignSwitch_{false};
    std::atomic<uint64_t> reason_{UINT64_MAX};
};
}
