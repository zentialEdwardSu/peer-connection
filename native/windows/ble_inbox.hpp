#pragma once

#include <cstddef>
#include <cstdint>
#include <deque>
#include <utility>
#include <vector>

namespace nl_ble {
constexpr int max_value = 512;
constexpr int max_hint = 31;
constexpr size_t max_events = 64;
constexpr size_t max_bytes = 2560;

enum event_kind { record = 1, ready = 2, closed = 3, mtu = 4, overflow = 5, failed = 6, candidate = 7,
    discovery_candidate = 8 };
enum start_result { start_failed = -1, started = 0, without_hint = 1 };

struct event {
    int kind;
    uint64_t link;
    std::vector<uint8_t> payload;
};

inline std::vector<uint8_t> encode_mtu(uint16_t mtu) {
    return {static_cast<uint8_t>(mtu), static_cast<uint8_t>(mtu >> 8)};
}

// Access from under the BLE state mutex. The terminal slot does not compete for
// space with records and stops producers before the consumer performs cleanup.
class inbox {
public:
    void start(uint64_t generation) {
        *this = {};
        generation_ = generation;
    }

    bool current(uint64_t generation) const {
        return generation != 0 && generation == generation_ && terminal_.kind == 0;
    }

    bool push(uint64_t generation, event value) {
        if (!current(generation)) return false;
        if (value.kind == discovery_candidate) {
            for (auto& pending : discoveries_) {
                if (pending.link == value.link) {
                    pending = std::move(value);
                    return true;
                }
            }
            if (discoveries_.size() == 32) discoveries_.pop_front();
            discoveries_.push_back(std::move(value));
            return true;
        }
        if (events_.size() == max_events || bytes_ + value.payload.size() > max_bytes) {
            fail(generation, overflow, value.link);
            return false;
        }
        bytes_ += value.payload.size();
        events_.push_back(std::move(value));
        return true;
    }

    void fail(uint64_t generation, int kind, uint64_t link = 0) {
        if (!current(generation)) return;
        events_.clear();
        discoveries_.clear();
        bytes_ = 0;
        terminal_ = {kind, link, {}};
    }

    const event* front() const {
        if (terminal_.kind != 0) return terminal_consumed_ ? nullptr : &terminal_;
        if (!events_.empty()) return &events_.front();
        return discoveries_.empty() ? nullptr : &discoveries_.front();
    }

    void pop() {
        if (terminal_.kind != 0) {
            terminal_consumed_ = true;
        } else if (!events_.empty()) {
            bytes_ -= events_.front().payload.size();
            events_.pop_front();
        } else {
            discoveries_.pop_front();
        }
    }

    void clear_discoveries() { discoveries_.clear(); }

private:
    uint64_t generation_ = 0;
    size_t bytes_ = 0;
    std::deque<event> events_;
    std::deque<event> discoveries_;
    event terminal_{};
    bool terminal_consumed_ = false;
};
}
