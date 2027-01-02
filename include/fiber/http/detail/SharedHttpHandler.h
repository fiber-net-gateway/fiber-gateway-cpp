#ifndef FIBER_HTTP_DETAIL_SHARED_HTTP_HANDLER_H
#define FIBER_HTTP_DETAIL_SHARED_HTTP_HANDLER_H

#include <atomic>
#include <cstdint>
#include <new>
#include <utility>

#include "../HttpExchange.h"

namespace fiber::http::detail {

// Intrusively reference-counted HttpHandler holder allocated with nothrow new,
// avoiding std::make_shared / std::shared_ptr control-block allocations inside
// noexcept boundaries.
class SharedHttpHandler {
public:
    SharedHttpHandler() noexcept = default;

    SharedHttpHandler(const SharedHttpHandler &other) noexcept : control_(other.control_) { retain(); }

    SharedHttpHandler &operator=(const SharedHttpHandler &other) noexcept {
        if (this == &other) {
            return *this;
        }
        reset();
        control_ = other.control_;
        retain();
        return *this;
    }

    SharedHttpHandler(SharedHttpHandler &&other) noexcept : control_(std::exchange(other.control_, nullptr)) {}

    SharedHttpHandler &operator=(SharedHttpHandler &&other) noexcept {
        if (this == &other) {
            return *this;
        }
        reset();
        control_ = std::exchange(other.control_, nullptr);
        return *this;
    }

    ~SharedHttpHandler() { reset(); }

    [[nodiscard]] static SharedHttpHandler create(const HttpHandler &handler) noexcept {
        auto *ctrl = new (std::nothrow) Control(handler, false);
        if (!ctrl) {
            return {};
        }
        return SharedHttpHandler(ctrl);
    }

    // Loop-affine variant: every retain/release after startup runs on the
    // owning worker's event loop, avoiding per-request atomic RMW and
    // cross-core cache-line contention.
    [[nodiscard]] static SharedHttpHandler create_local(const HttpHandler &handler) noexcept {
        auto *ctrl = new (std::nothrow) Control(handler, true);
        if (!ctrl) {
            return {};
        }
        return SharedHttpHandler(ctrl);
    }

    void reset() noexcept {
        Control *ctrl = std::exchange(control_, nullptr);
        if (!ctrl) {
            return;
        }
        if (ctrl->local) {
            if (--ctrl->local_refs == 0) {
                delete ctrl;
            }
        } else if (ctrl->atomic_refs.fetch_sub(1, std::memory_order_acq_rel) == 1) {
            delete ctrl;
        }
    }

    [[nodiscard]] explicit operator bool() const noexcept { return control_ != nullptr; }
    [[nodiscard]] const HttpHandler *get() const noexcept { return control_ ? &control_->handler : nullptr; }
    [[nodiscard]] const HttpHandler &operator*() const noexcept { return control_->handler; }
    [[nodiscard]] bool is_local() const noexcept { return control_ != nullptr && control_->local; }

private:
    struct alignas(64) Control {
        Control(HttpHandler h, bool is_local) noexcept : local(is_local), handler(std::move(h)) {}
        std::atomic<std::uint32_t> atomic_refs{1};
        std::uint32_t local_refs = 1;
        bool local = false;
        HttpHandler handler;
    };

    void retain() noexcept {
        if (!control_) {
            return;
        }
        if (control_->local) {
            ++control_->local_refs;
        } else {
            control_->atomic_refs.fetch_add(1, std::memory_order_relaxed);
        }
    }

    explicit SharedHttpHandler(Control *control) noexcept : control_(control) {}

    Control *control_ = nullptr;
};

} // namespace fiber::http::detail

#endif // FIBER_HTTP_DETAIL_SHARED_HTTP_HANDLER_H
