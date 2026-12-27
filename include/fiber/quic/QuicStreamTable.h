#ifndef FIBER_QUIC_QUIC_STREAM_TABLE_H
#define FIBER_QUIC_QUIC_STREAM_TABLE_H

#include <cstddef>
#include <cstdint>
#include <memory>
#include <type_traits>

#include "../common/Assert.h"
#include "../common/IoError.h"
#include "../common/NonCopyable.h"
#include "../common/NonMovable.h"
#include "QuicStream.h"

namespace fiber::quic {

class QuicStreamTable : public common::NonCopyable, public common::NonMovable {
public:
    QuicStreamTable() noexcept = default;
    ~QuicStreamTable();

    [[nodiscard]] bool init(std::size_t initial_stream_capacity = 0) noexcept;
    void clear() noexcept;
    [[nodiscard]] bool reserve_for_insert() noexcept;

    [[nodiscard]] QuicStream *find(std::uint64_t stream_id) noexcept;
    [[nodiscard]] const QuicStream *find(std::uint64_t stream_id) const noexcept;

    [[nodiscard]] bool insert(QuicStream::Lease &&lease) noexcept;
    [[nodiscard]] common::IoResult<std::size_t> prepare_insert_slot(std::uint64_t stream_id) noexcept;
    void commit_insert_slot(std::size_t slot, QuicStream::Lease &&lease) noexcept;
    [[nodiscard]] QuicStream::Lease erase(std::uint64_t stream_id) noexcept;

    [[nodiscard]] std::size_t size() const noexcept { return size_; }
    [[nodiscard]] std::size_t bucket_count() const noexcept { return bucket_count_; }
    [[nodiscard]] bool empty() const noexcept { return size_ == 0; }

    template<typename Fn>
    void for_each(Fn &&fn) noexcept {
        std::size_t remaining = size_;
        for (std::size_t i = 0; i < bucket_count_ && remaining > 0; ++i) {
            if (buckets_[i].stream) {
                --remaining;
                if constexpr (std::is_convertible_v<std::invoke_result_t<Fn &, QuicStream &>, bool>) {
                    if (!fn(*buckets_[i].stream)) {
                        break;
                    }
                } else {
                    fn(*buckets_[i].stream);
                }
            }
        }
    }

    template<typename Fn>
    void for_each(Fn &&fn) const noexcept {
        std::size_t remaining = size_;
        for (std::size_t i = 0; i < bucket_count_ && remaining > 0; ++i) {
            if (buckets_[i].stream) {
                --remaining;
                if constexpr (std::is_convertible_v<std::invoke_result_t<Fn &, const QuicStream &>, bool>) {
                    if (!fn(*buckets_[i].stream)) {
                        break;
                    }
                } else {
                    fn(*buckets_[i].stream);
                }
            }
        }
    }

    // Single-pass filtered erase. `on_erased` receives ownership of each removed
    // stream after the table invariants are restored, and must not insert into,
    // erase from, or clear this table. Shrinks once at the end if warranted.
    template<typename Pred, typename OnErased>
    void erase_if(Pred &&pred, OnErased &&on_erased) noexcept {
        if (size_ == 0 || bucket_count_ == 0) {
            return;
        }
        std::size_t start = 0;
        while (start < bucket_count_ && buckets_[start].stream != nullptr) {
            ++start;
        }
        FIBER_ASSERT(start < bucket_count_);

        const std::size_t m = mask();
        const Bucket *expected_buckets = buckets_.get();
        (void) expected_buckets;
        std::size_t remaining = size_;
        bool erased_any = false;
        for (std::size_t step = 0; step < bucket_count_ && remaining > 0;) {
            const std::size_t idx = (start + 1U + step) & m;
            QuicStream *stream = buckets_[idx].stream;
            if (stream == nullptr) {
                ++step;
                continue;
            }
            --remaining;
            if (!pred(*stream)) {
                ++step;
                continue;
            }
            erase_at_no_shrink(idx);
            erased_any = true;
            on_erased(QuicStream::Lease::adopt(stream));
            FIBER_ASSERT(buckets_.get() == expected_buckets);
            if (buckets_[idx].stream == nullptr) {
                ++step;
            }
        }
        if (erased_any) {
            maybe_shrink();
        }
    }

private:
    struct Bucket {
        std::uint64_t stream_id = 0;
        QuicStream *stream = nullptr;
    };

    [[nodiscard]] static std::size_t next_pow2(std::size_t value) noexcept;
    [[nodiscard]] static std::size_t target_bucket_count(std::size_t min_stream_capacity) noexcept;
    [[nodiscard]] static std::size_t hash_stream_id(std::uint64_t stream_id) noexcept;
    [[nodiscard]] std::size_t mask() const noexcept;
    [[nodiscard]] std::size_t probe_distance(std::size_t from, std::size_t to) const noexcept;
    [[nodiscard]] std::size_t find_slot(std::uint64_t stream_id) const noexcept;
    [[nodiscard]] bool should_shift_bucket(std::size_t hole, std::size_t current, std::size_t home) const noexcept;
    [[nodiscard]] bool ensure_capacity_for_insert() noexcept;
    [[nodiscard]] bool rehash(std::size_t new_bucket_count) noexcept;
    [[nodiscard]] static std::size_t find_insert_slot(const Bucket *buckets, std::size_t bucket_count,
                                                      std::uint64_t stream_id) noexcept;
    void erase_at_no_shrink(std::size_t index) noexcept;
    void erase_at(std::size_t index) noexcept;
    void maybe_shrink() noexcept;

    std::unique_ptr<Bucket[]> buckets_{};
    std::size_t bucket_count_ = 0;
    std::size_t size_ = 0;
};

} // namespace fiber::quic

#endif // FIBER_QUIC_QUIC_STREAM_TABLE_H
