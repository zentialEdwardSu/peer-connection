#pragma once

#include "pt_wfd_types.hpp"
#include <memory>

namespace pt {
struct Operation {
    virtual ~Operation() = default;
    virtual Clock::time_point deadline() const = 0;
    virtual void checkpoint() = 0;
    virtual void found(const Fields& fields) = 0;
    virtual bool pair(const Fields& ceremony, pt_wfd_pin& pin) = 0;
};

struct Platform {
    virtual ~Platform() = default;
    virtual uint32_t capabilities() = 0;
    virtual void recover() = 0;
    virtual Fields staCheck(bool) { throw Error{Unsupported}; }
    virtual void recoverSta() { throw Error{Unsupported}; }
    virtual Fields staStatus() const noexcept { return {}; }
    virtual void abortSta() { release(); }
    virtual void joinSta(const Fields& request, Operation& operation, Fields& result) = 0;
    virtual void startAp(Operation& operation, Fields& result) = 0;
    virtual void joinGc(const Fields& request, Operation& operation, Fields& result) = 0;
    virtual void scan(const Fields& request, Operation& operation) = 0;
    virtual void refresh() = 0;
    virtual void release() = 0;
    virtual void close() = 0;
};

// Constructed, used and destroyed on the calling thread, after COM is initialized.
std::unique_ptr<Platform> openPlatform(const Adapter& adapter);
}
