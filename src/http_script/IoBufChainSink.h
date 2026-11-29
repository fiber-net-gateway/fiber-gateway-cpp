#ifndef FIBER_HTTP_SCRIPT_IO_BUF_CHAIN_SINK_H
#define FIBER_HTTP_SCRIPT_IO_BUF_CHAIN_SINK_H

#include <fiber/common/json/JsonEncode.h>
#include <fiber/common/mem/IoBuf.h>
#include <fiber/common/mem/IoBufChain.h>

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <utility>

namespace fiber::http_script {

// Sink node payload capacity matching the io-buf node pool's fixed node size (same
// formula as HttpBodyPipe's coalesce buffers), so every sink allocation is a freelist pop.
inline constexpr std::size_t kJsonNodeCapacity =
        static_cast<std::size_t>(16 * 1024) - fiber::mem::kIoBufControlBlockSize;

// Writes generated JSON directly into an IoBufChain — the transport buffer write_all
// consumes — with no staging copy. Bytes land in the tail node at once but join the chain
// only at commit(), so the many tiny writes of a generator cost a compare and a copy. Call
// commit() before using the chain; moving the chain away after that is fine, the next write
// starts a fresh node. The only failure mode is pool allocation failure, reported as
// write() == false (the OutputSink OOM channel); the Generator surfaces that as ErrorState,
// indistinguishable from value-shape encode errors at the Result level, so the sink records
// it in oom_ for the caller's NoMem/Invalid mapping. Every node is allocated and solely
// owned here (no second handles), so the free region is safe to fill without the unique()
// guard the pipe paths need.
class IoBufChainSink final : public fiber::json::OutputSink {
public:
    explicit IoBufChainSink(fiber::mem::IoBufChain &out) noexcept : out_(out) {}

    [[nodiscard]] bool write(const char *data, std::size_t len) noexcept override {
        const auto room = static_cast<std::size_t>(end_ - cursor_);
        if (len == 0 || len > room) {
            return write_across_nodes(data, len);
        }
        if (len == 1) {
            *cursor_ = *data;
        } else {
            std::memcpy(cursor_, data, len);
        }
        cursor_ += len;
        return true;
    }

    void commit() noexcept {
        if (cursor_ != start_) {
            out_.commit_tailroom(static_cast<std::size_t>(cursor_ - start_));
        }
        start_ = nullptr;
        cursor_ = nullptr;
        end_ = nullptr;
    }

    [[nodiscard]] bool oom() const noexcept { return oom_; }

private:
    [[nodiscard]] bool write_across_nodes(const char *data, std::size_t len) noexcept {
        while (len != 0) {
            if (cursor_ == end_) {
                commit();
                if (!open_tail()) {
                    return false;
                }
            }
            const std::size_t room = std::min(len, static_cast<std::size_t>(end_ - cursor_));
            std::memcpy(cursor_, data, room);
            cursor_ += room;
            data += room;
            len -= room;
        }
        return true;
    }

    [[nodiscard]] bool open_tail() noexcept {
        fiber::mem::IoBuf *tail = out_.back();
        if (tail == nullptr || tail->tailroom() == 0) {
            fiber::mem::IoBuf fresh = fiber::mem::IoBuf::allocate(kJsonNodeCapacity);
            if (!fresh || !out_.append(std::move(fresh))) {
                oom_ = true;
                return false;
            }
            tail = out_.back();
        }
        start_ = reinterpret_cast<char *>(tail->writable_data());
        cursor_ = start_;
        end_ = start_ + tail->tailroom();
        return true;
    }

    fiber::mem::IoBufChain &out_;
    char *start_ = nullptr;
    char *cursor_ = nullptr;
    char *end_ = nullptr;
    bool oom_ = false;
};

} // namespace fiber::http_script

#endif // FIBER_HTTP_SCRIPT_IO_BUF_CHAIN_SINK_H
