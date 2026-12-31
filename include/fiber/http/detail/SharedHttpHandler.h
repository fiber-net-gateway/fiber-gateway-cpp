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

    SharedHttpHandler(const SharedHttpHandler &other) noexcept : control_(other.control_) {
        if (control_) {
            control_->refs.fetch_add(1, std::memory_order_relaxed);
        }
    }

    SharedHttpHandler &operator=(const SharedHttpHandler &other) noexcept {
        if (this == &other) {
            return *this;
        }
        reset();
        control_ = other.control_;
        if (control_) {
            control_->refs.fetch_add(1, std::memory_order_relaxed);
        }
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
        auto *ctrl = new (std::nothrow) Control(handler);
        if (!ctrl) {
            return {};
        }
        return SharedHttpHandler(ctrl);
    }

    void reset() noexcept {
        Control *ctrl = std::exchange(control_, nullptr);
        if (ctrl && ctrl->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) {
            delete ctrl;
        }
    }

    [[nodiscard]] explicit operator bool() const noexcept { return control_ != nullptr; }
    [[nodiscard]] const HttpHandler *get() const noexcept { return control_ ? &control_->handler : nullptr; }
    [[nodiscard]] const HttpHandler &operator*() const noexcept { return control_->handler; }

private:
    struct Control {
        explicit Control(HttpHandler h) noexcept : handler(std::move(h)) {}
        std::atomic<std::uint32_t> refs{1};
        HttpHandler handler;
    };

    explicit SharedHttpHandler(Control *control) noexcept : control_(control) {}

    Control *control_ = nullptr;
};

} // namespace fiber::http::detail

#endif // FIBER_HTTP_DETAIL_SHARED_HTTP_HANDLER_H
