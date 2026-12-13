#include "pt_wfd.h"
#include "pt_wfd_platform.hpp"
#include "pt_wfd_recovery.hpp"

#include <windows.h>
#include <objbase.h>
#include <roapi.h>
#include <condition_variable>
#include <deque>
#include <future>
#include <mutex>
#include <optional>
#include <set>
#include <thread>

namespace pt {
namespace {
using namespace std::chrono_literals;
constexpr size_t pendingLimit = 16;
constexpr size_t eventLimit = 64;

struct Pending {
    Frame frame;
    Bytes request;
    Clock::time_point deadline;
};

class Context {
public:
    explicit Context(Adapter adapter) : worker_([this, adapter] { work(adapter); }) {}
    ~Context() { close(); }
    Status opened() { return opened_.get_future().get(); }

    Status submit(const uint8_t* data, uint32_t size) {
        if (!data) return Format;
        Frame frame = decodeRequest(std::span(data, size));
        std::lock_guard lock(mutex_);
        if (closing_) return Cancelled;
        const auto existing = pending_.find(frame.id);
        if (existing != pending_.end()) {
            return std::ranges::equal(existing->second.request, std::span(data, size)) ? Ok : Format;
        }
        if (frame.id <= lastId_) return Stale;
        if (frame.kind == Cancel) return cancel(std::move(frame), data, size);
        if (frame.kind == Answer) {
            if (!ceremony_ || ceremony_->operation != number(frame.fields.at(Target)) ||
                ceremony_->generation != frame.generation) return Stale;
            const bool consent = number(frame.fields.at(Consent)) != 0;
            if (frame.fields.contains(Pin) != (consent && ceremony_->needsPin)) return Format;
        }
        // Ordinary work leaves room for control and its terminal, plus one LOST.
        const size_t reserved = frame.kind == Answer ? 2 : 3;
        if (pending_.size() >= pendingLimit - (frame.kind == Answer ? 1 : 2) ||
            events_.size() + pending_.size() + 1 + reserved > eventLimit)
            return Quota;
        if (frame.kind == Answer) ceremony_.reset();
        const auto remaining = frame.fields.contains(Remaining) ? number(frame.fields.at(Remaining)) : 60000;
        const auto id = frame.id;
        auto deadline = Clock::now() + std::chrono::milliseconds(remaining);
        pending_.emplace(id, Pending{std::move(frame), Bytes(data, data + size), deadline});
        queue_.push_back(id);
        lastId_ = id;
        changed_.notify_all();
        return Ok;
    }

    Status poll(uint32_t limit, uint8_t* out, uint32_t capacity, uint32_t* used) {
        if (!used || (!out && capacity)) return Format;
        *used = 0;
        std::unique_lock lock(mutex_);
        if (polling_) return Busy;
        polling_ = true;
        struct Reset { bool& value; ~Reset() { value = false; } } reset{polling_};
        changed_.wait_for(lock, std::chrono::milliseconds(limit), [&] { return closing_ || !events_.empty(); });
        if (closing_) return Cancelled;
        if (events_.empty()) return Timeout;
        const auto& next = events_.front();
        *used = static_cast<uint32_t>(next.size());
        if (capacity < next.size()) return TooLarge;
        std::ranges::copy(next, out);
        events_.pop_front();
        return Ok;
    }

    Status close() {
        {
            std::lock_guard lock(mutex_);
            closing_ = true;
            changed_.notify_all();
        }
        if (worker_.joinable()) worker_.join();
        return closeStatus_;
    }

private:
    struct CeremonyGate {
        uint64_t operation;
        uint64_t generation;
        bool needsPin;
    };

    Status cancel(Frame frame, const uint8_t* data, uint32_t size) {
        const auto target = number(frame.fields.at(Target));
        const auto operation = pending_.find(target);
        if (operation == pending_.end() || operation->second.frame.generation != frame.generation ||
            operation->second.frame.kind == Answer || operation->second.frame.kind == Cancel) return Stale;
        const auto waiting = std::ranges::find(queue_, target);
        if (waiting != queue_.end()) {
            if (events_.size() + pending_.size() + (cancellable_ ? 3 : 2) > eventLimit) return Quota;
            const auto original = operation->second.frame;
            queue_.erase(waiting);
            lastId_ = frame.id;
            finish(frame, event(frame, Done));
            auto terminal = errorEvent(original, Failed, {Cancelled});
            if (strictSta(original)) terminal.fields.emplace(StaUplinkChanged, scalar(0, 1));
            finish(original, terminal);
            return Ok;
        }
        if (cancellable_ != target || cancelPending_) return Stale;
        if (pending_.size() >= pendingLimit || events_.size() + pending_.size() + 2 > eventLimit) return Quota;
        lastId_ = frame.id;
        cancelPending_ = true;
        ceremony_.reset();
        queue_.push_front(frame.id);
        const auto id = frame.id;
        pending_.emplace(id, Pending{std::move(frame), Bytes(data, data + size), operation->second.deadline});
        changed_.notify_all();
        return Ok;
    }

    class ActiveOperation : public Operation {
    public:
        ActiveOperation(Context& context, const Pending& pending) : context_(context), pending_(pending) {}

        Clock::time_point deadline() const override { return pending_.deadline; }

        void checkpoint() override {
            std::lock_guard lock(context_.mutex_);
            check();
        }

        void seal() {
            std::lock_guard lock(context_.mutex_);
            check();
            context_.cancellable_ = 0;
        }

    private:
        void check() {
            if (context_.closing_) throw Error{Cancelled};
            if (auto cancel = context_.takeControl(Cancel, pending_.frame)) {
                context_.finish(*cancel, event(*cancel, Done));
                throw Error{Cancelled};
            }
            if (Clock::now() >= pending_.deadline) throw Error{Timeout};
        }

    public:
        void found(Fields fields) override {
            if (!found_.insert(fields.at(Aep)).second) return;
            if (found_.size() > eventLimit) throw Error{Quota};
            std::lock_guard lock(context_.mutex_);
            if (context_.events_.size() + context_.pending_.size() + 3 < eventLimit)
                context_.emit(event(pending_.frame, Found, std::move(fields)));
        }

        void progress(GcPhase phase) override {
            std::lock_guard lock(context_.mutex_);
            check();
            if (context_.events_.size() + context_.pending_.size() + 3 < eventLimit)
                context_.emit(event(pending_.frame, Progress, {{PhaseCode, scalar(phase, 1)}}));
        }

        Frame pair(Fields ceremony) override {
            const auto needsPin = number(ceremony.at(PairKind)) == 3;
            {
                std::lock_guard lock(context_.mutex_);
                if (context_.events_.size() + context_.pending_.size() + 4 > eventLimit) throw Error{Quota};
                check();
                context_.ceremony_ = CeremonyGate{pending_.frame.id, pending_.frame.generation, needsPin};
                context_.emit(event(pending_.frame, Ceremony, std::move(ceremony)));
            }
            for (;;) {
                std::unique_lock lock(context_.mutex_);
                check();
                if (auto answer = context_.takeControl(Answer, pending_.frame)) {
                    context_.finish(*answer, event(*answer, Done));
                    return std::move(*answer);
                }
                context_.changed_.wait_for(lock, 20ms);
            }
        }

    private:
        Context& context_;
        const Pending& pending_;
        std::set<Bytes> found_;
    };

    // Caller holds the context mutex. Controls are matched by operation and generation.
    std::optional<Frame> takeControl(Kind kind, const Frame& operation) {
        for (auto i = queue_.begin(); i != queue_.end(); ++i) {
            const auto& frame = pending_.at(*i).frame;
            if (frame.kind == kind && frame.generation == operation.generation &&
                number(frame.fields.at(Target)) == operation.id) {
                queue_.erase(i);
                return frame;
            }
        }
        return {};
    }

    void emit(const Frame& frame) {
        events_.push_back(encode(frame));
        changed_.notify_all();
    }

    void finish(const Frame& request, const Frame& terminal) {
        auto pending = pending_.find(request.id);
        if (pending != pending_.end()) {
            SecureZeroMemory(pending->second.request.data(), pending->second.request.size());
            pending_.erase(pending);
        }
        if (!closing_) emit(terminal);
    }

    void work(Adapter adapter) {
#ifndef PT_WFD_FAKE_PLATFORM
        const HRESULT apartment = RoInitialize(RO_INIT_MULTITHREADED);
        if (FAILED(apartment)) {
            opened_.set_value(Internal);
            return;
        }
#endif
        try {
            auto platform = openPlatform(adapter);
            opened_.set_value(Ok);
            run(*platform);
            try {
                platform->release();
            } catch (const Error& e) {
                closeStatus_ = e.status;
            } catch (...) {
                closeStatus_ = Internal;
            }
        } catch (...) {
            const Status status = [] {
                try { throw; } catch (const Error& e) { return e.status; } catch (...) { return Internal; }
            }();
            try { opened_.set_value(status); } catch (const std::future_error&) {
                std::lock_guard lock(mutex_);
                closing_ = true;
                closeStatus_ = status;
                changed_.notify_all();
            }
        }
#ifndef PT_WFD_FAKE_PLATFORM
        RoUninitialize();
#endif
    }

    void run(Platform& platform) {
        bool recovered = false;
        std::optional<Frame> lease;
        bool leaseLost = false;
        std::optional<Error> preservationFailure;
        bool requireHealthyRelease = false;
        bool strictStaLease = false;
        bool strictCleanupPending = false;
        for (;;) {
            std::optional<Pending> pending;
            {
                std::unique_lock lock(mutex_);
                changed_.wait_for(lock, 100ms, [&] { return closing_ || !queue_.empty(); });
                if (closing_) break;
                if (!queue_.empty()) {
                    pending = pending_.at(queue_.front());
                    queue_.pop_front();
                    const auto kind = pending->frame.kind;
                    if (kind == FindGc || kind == JoinSta || kind == StartAp || kind == JoinGc)
                        cancellable_ = pending->frame.id;
                }
            }
            if (lease && !leaseLost) {
                try {
                    platform.refresh();
                } catch (...) {
                    leaseLost = true;
                    if (requireHealthyRelease) {
                        try { throw; }
                        catch (const Error& error) { preservationFailure = error; }
                        catch (...) { preservationFailure = Error{GroupLost}; }
                    }
                    const auto publishLost = [&] {
                        std::lock_guard lock(mutex_);
                        if (closing_) return;
                        auto lost = errorEvent(*lease, Lost, {GroupLost});
                        if (strictStaLease) {
                            lost.fields.merge(platform.staStatus());
                            lost.fields[StaRecoveryOutcome] = scalar(static_cast<uint8_t>(StaOutcome::RecoveryPending), 1);
                        }
                        emit(lost);
                    };
                    if (strictStaLease) publishLost();
                    try { platform.release(); } catch (...) {
                        recovered = false;
                        strictCleanupPending = strictStaLease;
                    }
                    if (!strictStaLease) publishLost();
                }
            }
            if (!pending) continue;
            const auto& request = pending->frame;
            auto terminal = event(request, Done);
            bool reportSta = false;
            try {
                switch (request.kind) {
                    case Query:
                        terminal = event(request, Caps, {{Modes, scalar(platform.capabilities())}});
                        break;
                    case Recover:
                        if (lease && !leaseLost) throw Error{Busy};
                        recovered = false;
                        platform.recover();
                        lease.reset();
                        recovered = true;
                        break;
                    case StaCheck:
                        if (lease) throw Error{Busy};
                        reportSta = true;
                        terminal.fields = platform.staCheck(request);
                        break;
                    case RecoverSta:
                        if (lease && (!leaseLost || !strictStaLease)) throw Error{Busy};
                        reportSta = true;
                        platform.recoverSta();
                        strictCleanupPending = false;
                        lease.reset();
                        break;
                    case Release:
                        if (!lease || request.lease != lease->lease || request.generation != lease->generation)
                            throw Error{Stale};
                        reportSta = strictStaLease;
                        leaseLost = true;
                        try { platform.release(); } catch (...) {
                            recovered = false;
                            strictCleanupPending = strictStaLease;
                            throw;
                        }
                        strictCleanupPending = false;
                        terminal.lease = request.lease;
                        lease.reset();
                        if (const auto failure = std::exchange(preservationFailure, {})) throw *failure;
                        break;
                    case FindGc: {
                        if (lease) throw Error{Busy};
                        ActiveOperation operation(*this, *pending);
                        operation.checkpoint();
                        platform.scan(request, operation);
                        operation.seal();
                        terminal = event(request, ScanEnd);
                        break;
                    }
                    case JoinSta: case StartAp: case JoinGc: {
                        if (lease || strictCleanupPending) throw Error{Busy};
                        // Only a station join changes the saved infrastructure profile.
                        // An independent GO/GC must leave any STA recovery journal alone.
                        if (request.kind == JoinSta && !strictSta(request) && !recovered) throw Error{Approval};
                        ActiveOperation operation(*this, *pending);
                        operation.checkpoint();
                        try {
                            reportSta = strictSta(request);
                            if (reportSta) recovered = false;
                            auto fields = platform.start(request, operation);
                            operation.seal();
                            terminal = event(request, Up, std::move(fields), request.id);
                            lease = request;
                            strictStaLease = reportSta;
                            requireHealthyRelease = strictStaLease || request.kind == StartAp ||
                                (request.kind == JoinGc && request.fields.contains(Ssid));
                            preservationFailure.reset();
                            lease->lease = request.id;
                            lease->fields.clear();
                            leaseLost = false;
                        } catch (...) {
                            try {
                                if (strictSta(request)) platform.abortSta();
                                else platform.release();
                            } catch (...) {
                                recovered = false;
                                strictCleanupPending = reportSta;
                            }
                            throw;
                        }
                        break;
                    }
                    default: throw Error{Stale};
                }
            } catch (const Error& e) {
                terminal = errorEvent(request, Failed, e);
            } catch (...) {
                terminal = errorEvent(request, Failed, {Internal});
            }
            if (reportSta) terminal.fields.merge(platform.staStatus());
            if (terminal.kind == Failed && strictSta(request) && !reportSta)
                terminal.fields.emplace(StaUplinkChanged, scalar(0, 1));
            std::lock_guard lock(mutex_);
            if (cancellable_ == request.id) {
                cancellable_ = 0;
                ceremony_.reset();
                if (auto cancel = takeControl(Cancel, request)) {
                    finish(*cancel, event(*cancel, Done));
                    auto cancelled = errorEvent(request, Failed, {Cancelled});
                    cancelled.fields.merge(std::move(terminal.fields));
                    cancelled.fields.erase(ErrorDomain);
                    cancelled.fields.erase(ErrorValue);
                    terminal = std::move(cancelled);
                }
            }
            cancelPending_ = false;
            if (auto answer = takeControl(Answer, request))
                finish(*answer, errorEvent(*answer, Failed, {Stale}));
            finish(request, terminal);
        }
    }

    std::mutex mutex_;
    std::condition_variable changed_;
    std::map<uint64_t, Pending> pending_;
    std::deque<uint64_t> queue_;
    std::deque<Bytes> events_;
    uint64_t lastId_ = 0;
    uint64_t cancellable_ = 0;
    std::optional<CeremonyGate> ceremony_;
    bool cancelPending_ = false;
    bool closing_ = false;
    bool polling_ = false;
    Status closeStatus_ = Ok;
    std::promise<Status> opened_;
    std::thread worker_;
};

std::mutex registryMutex;
std::map<uint64_t, std::shared_ptr<Context>> contexts;
uint64_t nextContext = 0;

std::shared_ptr<Context> findContext(uint64_t id) {
    std::lock_guard lock(registryMutex);
    auto current = contexts.find(id);
    if (current == contexts.end()) throw Error{Cancelled};
    return current->second;
}

template <typename F> int32_t boundary(F&& f) noexcept {
    try { return f(); } catch (const Error& error) { return error.status; } catch (...) { return Internal; }
}
}
}

extern "C" {
uint32_t __cdecl pt_wfd_abi_version() { return pt::abi; }

int32_t __cdecl pt_wfd_open(uint32_t abi, const uint8_t adapter_guid[16], uint64_t* ctx) {
    return pt::boundary([&] {
        if (!ctx || !adapter_guid) return pt::Format;
        *ctx = 0;
        if (abi != pt::abi) return pt::Version;
        pt::Adapter adapter;
        std::copy_n(adapter_guid, adapter.size(), adapter.begin());
        if (std::ranges::all_of(adapter, [](auto byte) { return byte == 0; })) return pt::Interface;
        auto context = std::make_shared<pt::Context>(adapter);
        const auto result = context->opened();
        if (result != pt::Ok) return result;
        std::lock_guard lock(pt::registryMutex);
        if (pt::nextContext == INT64_MAX) return pt::Quota;
        *ctx = ++pt::nextContext;
        pt::contexts.emplace(*ctx, std::move(context));
        return pt::Ok;
    });
}

int32_t __cdecl pt_wfd_submit(uint64_t ctx, const uint8_t* request, uint32_t bytes) {
    return pt::boundary([&] { return pt::findContext(ctx)->submit(request, bytes); });
}

int32_t __cdecl pt_wfd_poll(uint64_t ctx, uint32_t timeout_ms, uint8_t* out, uint32_t capacity, uint32_t* used) {
    if (used) *used = 0;
    return pt::boundary([&] { return pt::findContext(ctx)->poll(timeout_ms, out, capacity, used); });
}

int32_t __cdecl pt_wfd_close(uint64_t ctx) {
    return pt::boundary([&] {
        std::shared_ptr<pt::Context> context;
        {
            std::lock_guard lock(pt::registryMutex);
            auto found = pt::contexts.find(ctx);
            if (found == pt::contexts.end()) return pt::Cancelled;
            context = std::move(found->second);
            pt::contexts.erase(found);
        }
        return context->close();
    });
}
}
