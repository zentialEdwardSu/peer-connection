#include "pt_wfd.h"
#include "pt_wfd_platform.hpp"
#include "pt_wfd_recovery.hpp"

#include <windows.h>
#include <objbase.h>
#include <roapi.h>
#include <condition_variable>
#include <deque>
#include <future>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <thread>

namespace pt {
namespace {
using namespace std::chrono_literals;
constexpr size_t pendingLimit = 16;
constexpr size_t eventLimit = 64;

bool validRequest(const Frame& request) {
    const auto& f = request.fields;
    if (request.status || !request.id || request.id > INT64_MAX || !request.generation ||
        request.generation > INT64_MAX || request.lease > INT64_MAX ||
        (request.kind == Release) != (request.lease != 0) || f.target > INT64_MAX ||
        f.luid || f.if_index || f.modes || f.error_domain || f.error_value || f.pair_kind ||
        f.sta_recovery_outcome || f.sta_uplink_changed || f.sta_association || f.local.len || f.name.len ||
        std::ranges::any_of(f.guid, [](uint8_t b) { return b != 0; })) return false;
    if (f.ssid.len > std::size(f.ssid.data) || f.pass.len > std::size(f.pass.data) ||
        f.aep.len > std::size(f.aep.data) || f.pin.len > std::size(f.pin.data) ||
        f.remaining_ms > 60000 || f.consent > 1 || f.system_pairing > 1 || f.sta_allow_disruption > 1)
        return false;
    if (f.pass.len && (f.pass.len < 8 || !std::ranges::all_of(bytes(f.pass),
        [](uint8_t b) { return b >= 32 && b <= 126; }))) return false;
    if (f.pin.len && (f.pin.len < 4 || !std::ranges::all_of(bytes(f.pin),
        [](uint8_t b) { return b >= '0' && b <= '9'; }))) return false;
    if (f.aep.len && (text(f.aep).find('\0') != std::string_view::npos ||
        !MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text(f.aep).data(),
            static_cast<int>(f.aep.len), nullptr, 0))) return false;
    const bool noGroup = !f.ssid.len && !f.remote.len && !f.frequency_mhz;
    const bool noPeer = !f.remote.len && !f.frequency_mhz;
    const bool directGroup = f.ssid.len >= 9 && text(f.ssid).starts_with("DIRECT-") &&
        validGroupFrequency(f.frequency_mhz) && f.remote.len == 4 && directIpv4(bytes(f.remote));
    const bool noEndpoint = noGroup && !f.pass.len && !f.aep.len;
    const bool idle = noEndpoint && !f.remaining_ms && !f.system_pairing;
    const bool ordinary = !f.target && !f.pin.len;
    switch (request.kind) {
        case Query: case Release: case Recover: case RecoverSta:
            return ordinary && idle && !f.consent && !f.sta_allow_disruption;
        case StaCheck:
            return ordinary && idle && !f.consent;
        case JoinSta:
            return ordinary && f.ssid.len && f.pass.len && f.remaining_ms && !f.aep.len &&
                !f.system_pairing && (directGroup || (noPeer && !f.sta_allow_disruption));
        case StartAp:
            return ordinary && noEndpoint && f.remaining_ms && !f.system_pairing && !f.sta_allow_disruption;
        case FindGc:
            return ordinary && f.remaining_ms && !f.pass.len && !f.consent && !f.system_pairing &&
                !f.sta_allow_disruption && (directGroup || (noGroup && !f.aep.len));
        case JoinGc:
            return ordinary && f.remaining_ms && !f.pass.len && !f.sta_allow_disruption &&
                ((noGroup && f.aep.len) || (directGroup && f.system_pairing));
        case Answer:
            return idle && f.target && !f.sta_allow_disruption && (!f.pin.len || f.consent);
        case Cancel:
            return idle && f.target && !f.sta_allow_disruption && !f.consent && !f.pin.len;
        default:
            return false;
    }
}

void wipeCredentials(Fields& fields) noexcept {
    SecureZeroMemory(&fields.pass, sizeof(fields.pass));
    SecureZeroMemory(&fields.pin, sizeof(fields.pin));
}

struct StoredFrame {
    Frame frame;

    explicit StoredFrame(const Frame& source) : frame(source) {}
    StoredFrame(const StoredFrame&) = delete;
    StoredFrame& operator=(const StoredFrame&) = delete;
    ~StoredFrame() { wipeCredentials(frame.fields); }
};

struct Pending : StoredFrame {
    using StoredFrame::StoredFrame;
    Clock::time_point deadline{};
};

class Context {
public:
    explicit Context(Adapter adapter) : worker_([this, adapter] { work(adapter); }) {}
    ~Context() { close(); }
    Status opened() { return opened_.get_future().get(); }

    Status submit(const Frame& frame) {
        if (!validRequest(frame)) return Format;
        std::lock_guard lock(mutex_);
        if (closing_) return Cancelled;
        const auto existing = pending_.find(frame.id);
        if (existing != pending_.end()) {
            return sameFrame(existing->second.frame, frame) ? Ok : Format;
        }
        if (frame.id <= lastId_) return Stale;
        if (frame.kind == Cancel) return cancel(frame);
        if (frame.kind == Answer) {
            if (!ceremony_ || ceremony_->operation != frame.fields.target ||
                ceremony_->generation != frame.generation) return Stale;
            if ((frame.fields.pin.len != 0) != (frame.fields.consent && ceremony_->needsPin)) return Format;
        }
        // Ordinary work leaves room for control and its terminal, plus one LOST.
        const size_t reserved = frame.kind == Answer ? 2 : 3;
        if (pending_.size() >= pendingLimit - (frame.kind == Answer ? 1 : 2) ||
            events_.size() + pending_.size() + 1 + reserved > eventLimit)
            return Quota;
        if (frame.kind == Answer) ceremony_.reset();
        const auto remaining = frame.fields.remaining_ms ? frame.fields.remaining_ms : 60000;
        const auto id = frame.id;
        pending_.try_emplace(id, frame).first->second.deadline = Clock::now() + std::chrono::milliseconds(remaining);
        queue_.push_back(id);
        lastId_ = id;
        changed_.notify_all();
        return Ok;
    }

    Status poll(uint32_t limit, Frame& out) {
        std::unique_lock lock(mutex_);
        if (polling_) return Busy;
        polling_ = true;
        struct Reset { bool& value; ~Reset() { value = false; } } reset{polling_};
        changed_.wait_for(lock, std::chrono::milliseconds(limit), [&] { return closing_ || !events_.empty(); });
        if (closing_) return Cancelled;
        if (events_.empty()) return Timeout;
        out = events_.front().frame;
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

    Status cancel(const Frame& frame) {
        const auto target = frame.fields.target;
        const auto operation = pending_.find(target);
        if (operation == pending_.end() || operation->second.frame.generation != frame.generation ||
            operation->second.frame.kind == Answer || operation->second.frame.kind == Cancel) return Stale;
        const auto waiting = std::ranges::find(queue_, target);
        if (waiting != queue_.end()) {
            if (events_.size() + pending_.size() + (cancellable_ ? 3 : 2) > eventLimit) return Quota;
            const auto& original = operation->second.frame;
            queue_.erase(waiting);
            lastId_ = frame.id;
            finish(frame, event(frame, Done));
            auto terminal = errorEvent(original, Failed, {Cancelled});
            if (strictSta(original)) terminal.fields.sta_uplink_changed = 1;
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
        pending_.try_emplace(id, frame).first->second.deadline = operation->second.deadline;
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
        void found(const Fields& fields) override {
            if (!found_.emplace(text(fields.aep)).second) return;
            if (found_.size() > eventLimit) throw Error{Quota};
            std::lock_guard lock(context_.mutex_);
            if (context_.events_.size() + context_.pending_.size() + 3 < eventLimit)
                context_.emit(event(pending_.frame, Found), &fields);
        }

        bool pair(const Fields& ceremony, pt_wfd_pin& pin) override {
            const auto needsPin = ceremony.pair_kind == 3;
            {
                std::lock_guard lock(context_.mutex_);
                if (context_.events_.size() + context_.pending_.size() + 4 > eventLimit) throw Error{Quota};
                check();
                context_.ceremony_ = CeremonyGate{pending_.frame.id, pending_.frame.generation, needsPin};
                context_.emit(event(pending_.frame, Ceremony), &ceremony);
            }
            for (;;) {
                std::unique_lock lock(context_.mutex_);
                check();
                if (auto answer = context_.takeControl(Answer, pending_.frame)) {
                    const bool consent = answer->fields.consent != 0;
                    pin = answer->fields.pin;
                    context_.finish(*answer, event(*answer, Done));
                    return consent;
                }
                context_.changed_.wait_for(lock, 20ms);
            }
        }

    private:
        Context& context_;
        const Pending& pending_;
        std::set<std::string> found_;
    };

    // Caller holds the context mutex. Controls are matched by operation and generation.
    const Frame* takeControl(Kind kind, const Frame& operation) {
        for (auto i = queue_.begin(); i != queue_.end(); ++i) {
            const auto& frame = pending_.at(*i).frame;
            if (frame.kind == kind && frame.generation == operation.generation &&
                frame.fields.target == operation.id) {
                queue_.erase(i);
                return &frame;
            }
        }
        return nullptr;
    }

    void emit(const Frame& frame, const Fields* fields = nullptr) {
        auto& event = events_.emplace_back(frame).frame;
        if (fields) event.fields = *fields;
        changed_.notify_all();
    }

    void finish(const Frame& request, const Frame& terminal) {
        const auto id = request.id;
        pending_.erase(id);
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
            const Pending* pending = nullptr;
            {
                std::unique_lock lock(mutex_);
                changed_.wait_for(lock, 100ms, [&] { return closing_ || !queue_.empty(); });
                if (closing_) break;
                if (!queue_.empty()) {
                    // Queued cancellation can only remove requests that remain in queue_.
                    // This active entry stays in the map until the worker finishes it.
                    pending = &pending_.at(queue_.front());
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
                            lost.fields.sta_uplink_changed = platform.staStatus().sta_uplink_changed;
                            lost.fields.sta_recovery_outcome = static_cast<uint32_t>(StaOutcome::RecoveryPending);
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
            StoredFrame reply(event(request, Done));
            auto& terminal = reply.frame;
            bool reportSta = false;
            try {
                switch (request.kind) {
                    case Query:
                        terminal.kind = Caps;
                        terminal.fields.modes = platform.capabilities();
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
                        if (!request.fields.consent) throw Error{Approval};
                        // Only a station join changes the saved infrastructure profile.
                        // An independent GO/GC must leave any STA recovery journal alone.
                        if (request.kind == JoinSta && !strictSta(request) && !recovered) throw Error{Approval};
                        ActiveOperation operation(*this, *pending);
                        operation.checkpoint();
                        try {
                            reportSta = strictSta(request);
                            if (reportSta) recovered = false;
                            platform.start(request, operation, terminal.fields);
                            operation.seal();
                            terminal.kind = Up;
                            terminal.lease = request.id;
                            lease = frame(Up, request.id, request.generation, request.id);
                            strictStaLease = reportSta;
                            requireHealthyRelease = strictStaLease || request.kind == StartAp ||
                                (request.kind == JoinGc && request.fields.ssid.len);
                            preservationFailure.reset();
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
                wipeCredentials(terminal.fields);
                terminal = errorEvent(request, Failed, e);
            } catch (...) {
                wipeCredentials(terminal.fields);
                terminal = errorEvent(request, Failed, {Internal});
            }
            if (reportSta) {
                const auto status = platform.staStatus();
                if (status.sta_recovery_outcome) terminal.fields.sta_recovery_outcome = status.sta_recovery_outcome;
                if (status.sta_uplink_changed) terminal.fields.sta_uplink_changed = status.sta_uplink_changed;
            }
            if (terminal.kind == Failed && strictSta(request) && !reportSta)
                terminal.fields.sta_uplink_changed = 1;
            std::lock_guard lock(mutex_);
            if (cancellable_ == request.id) {
                cancellable_ = 0;
                ceremony_.reset();
                if (auto cancel = takeControl(Cancel, request)) {
                    finish(*cancel, event(*cancel, Done));
                    terminal.kind = Failed;
                    terminal.status = Cancelled;
                    terminal.lease = request.lease;
                    terminal.fields.error_domain = 0;
                    terminal.fields.error_value = 0;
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
    std::deque<StoredFrame> events_;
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

int32_t __cdecl pt_wfd_submit_v2(uint64_t ctx, const pt_wfd_frame* request) {
    if (!request) return pt::Format;
    return pt::boundary([&] { return pt::findContext(ctx)->submit(*request); });
}

int32_t __cdecl pt_wfd_poll_v2(uint64_t ctx, uint32_t timeout_ms, pt_wfd_frame* out) {
    if (!out) return pt::Format;
    *out = {};
    return pt::boundary([&] { return pt::findContext(ctx)->poll(timeout_ms, *out); });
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
