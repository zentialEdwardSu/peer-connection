#pragma once

#include "pt_wfd_protocol.hpp"
#include <memory>

namespace pt {
struct Operation {
    virtual ~Operation() = default;
    virtual Clock::time_point deadline() const = 0;
    virtual void checkpoint() = 0;
    virtual void found(Fields fields) = 0;
    virtual Frame pair(Fields ceremony) = 0;
    virtual void progress(GcPhase) {}
};

struct Platform {
    virtual ~Platform() = default;
    virtual uint32_t capabilities() = 0;
    virtual void recover() = 0;
    virtual Fields staCheck(const Frame&) { throw Error{Unsupported}; }
    virtual void recoverSta() { throw Error{Unsupported}; }
    virtual Fields staStatus() const { return {}; }
    virtual void abortSta() { release(); }
    virtual Fields start(const Frame& request, Operation& operation) = 0;
    virtual void scan(const Frame& request, Operation& operation) = 0;
    virtual void refresh() = 0;
    virtual void release() = 0;
};

// Constructed, used and destroyed on the adapter's worker, after COM is initialized.
std::unique_ptr<Platform> openPlatform(const Adapter& adapter);
}
