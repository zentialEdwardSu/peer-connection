#pragma once

#include <algorithm>
#include <map>
#include <string>
#include <utility>
#include <vector>

namespace pt {
// Only the adapter worker services or closes an association set.
template<class Request, class Async, class Device>
class ApAssociations {
public:
    template<class Requests, class Start, class Await, class Id, class Disconnected>
    void service(Requests requests, Start start, Await await, Id id, Disconnected disconnected) {
        if (closed_) return;
        for (auto& request : requests) {
            if (pending_.size() + devices_.size() >= 16) break;
            if (auto operation = start(request))
                pending_.push_back({std::move(request), std::move(*operation)});
        }
        std::erase_if(pending_, [&](auto& pending) {
            auto result = await(pending.operation);
            if (!result) return false;
            if (*result) {
                auto identity = id(*result);
                devices_.try_emplace(std::move(identity), std::move(*result));
            }
            return true;
        });
        std::erase_if(devices_, [&](const auto& entry) { return disconnected(entry.second); });
    }

    template<class Cancel>
    void close(Cancel cancel) {
        closed_ = true;
        for (const auto& pending : pending_) {
            try { cancel(pending.operation); } catch (...) {}
        }
        pending_.clear();
        devices_.clear();
    }

    size_t size() const { return devices_.size(); }

private:
    struct Pending {
        Request request;
        Async operation;
    };
    std::vector<Pending> pending_;
    std::map<std::wstring, Device> devices_;
    bool closed_ = false;
};
}

