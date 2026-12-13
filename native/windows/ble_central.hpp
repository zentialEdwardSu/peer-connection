#pragma once

#include "ble_inbox.hpp"
#include "ble_discovery.hpp"
#include <functional>
#include <memory>
#include <thread>

namespace nl_ble {
class central {
public:
    using sink = std::function<bool(event)>;

    explicit central(sink publish, bool dynamic_discovery = false);
    ~central();
    bool started();
    bool connect(uint64_t candidate, std::optional<discovery_hint> const& expected = std::nullopt);
    bool has_selection();
    bool write(uint64_t link, const uint8_t* bytes, int length);
    bool disconnect(uint64_t link);
    bool stop();

private:
    struct state;
    std::shared_ptr<state> state_;
    std::thread worker_;
};
}
