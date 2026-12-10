#pragma once
#include "pt_wfd_platform.hpp"
#include <mutex>
#include <optional>
#include <utility>

namespace pt {
template<class Args, class Deferral>
class PairingInbox {
public:
    struct Ceremony {
        Args args;
        Deferral deferral;
        Ceremony(Args args, Deferral deferral) : args(std::move(args)), deferral(std::move(deferral)) {}
        Ceremony(const Ceremony&) = delete;
        Ceremony(Ceremony&& other) noexcept
            : args(std::move(other.args)), deferral(std::exchange(other.deferral, Deferral{nullptr})) {}
        ~Ceremony() { if (deferral) { try { deferral.Complete(); } catch (...) {} } }
    };

    void publish(Args args, Deferral deferral) {
        Ceremony ceremony(std::move(args), std::move(deferral));
        std::lock_guard lock(mutex_);
        if (!closed_ && !pending_) pending_.emplace(std::move(ceremony));
    }

    std::optional<Ceremony> take() {
        std::lock_guard lock(mutex_);
        auto result = std::move(pending_);
        pending_.reset();
        return result;
    }

    void close() {
        std::optional<Ceremony> retired;
        {
            std::lock_guard lock(mutex_);
            closed_ = true;
            if (pending_) retired.emplace(std::move(*pending_));
            pending_.reset();
        }
    }

private:
    std::mutex mutex_;
    bool closed_ = false;
    std::optional<Ceremony> pending_;
};

template<class Inbox, class Running, class Paired, class Cancel, class Service, class Pause>
void finishPairing(Inbox& inbox, Operation& operation, Running running, Paired paired,
                   Cancel cancel, Service service, Pause pause) {
    try {
        while (running()) {
            operation.checkpoint();
            if (auto ceremony = inbox.take()) service(ceremony->args);
            pause();
        }
        operation.checkpoint();
        if (!paired()) throw Error{Auth};
    } catch (...) {
        inbox.close();
        try { cancel(); } catch (...) {}
        throw;
    }
    inbox.close();
}

template<class Running, class Cancel, class Pause>
void quiescePairing(Running running, Cancel cancel, Pause pause) {
    if (!running()) return;
    cancel();
    while (running()) if (!pause()) throw Error{Timeout};
}
}

