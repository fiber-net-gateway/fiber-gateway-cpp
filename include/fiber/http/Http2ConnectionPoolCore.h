#ifndef FIBER_HTTP_HTTP2_CONNECTION_POOL_CORE_H
#define FIBER_HTTP_HTTP2_CONNECTION_POOL_CORE_H

#include <atomic>
#include <optional>

#include <fiber/http/ClientHttp2Exchange.h>
#include <fiber/http/Http2ConnectionPoolEntry.h>
#include <fiber/http/HttpConnectionBucketIndex.h>

namespace fiber::http {

class Http2ConnectionPoolCore : public common::NonCopyable, public common::NonMovable {
public:
    struct Options {
        // Forwarded into each connection's h2 options as its stream budget:
        // the pre-SETTINGS assumption and the permanent clamp in one. The
        // pool's per-connection capacity is exactly this budget, so it is
        // also the lease limit per connection.
        std::uint32_t local_concurrent_streams_limit = 16;
        std::uint64_t max_streams_lifetime = 0;
        std::size_t max_connections_per_group = 4;
        std::size_t max_connections_total = 64;
        std::size_t max_concurrent_dials_per_group = 1;
        std::size_t max_idle_total = 16;
        std::chrono::milliseconds idle_timeout{60000};
        // Backoff a group waits after a failed dial before anyone retries it.
        // Doubles per consecutive failure up to max_dial_retry_backoff, and
        // resets on the first success.
        std::chrono::milliseconds dial_retry_backoff{10};
        std::chrono::milliseconds max_dial_retry_backoff{1000};
        std::size_t initial_group_capacity = 0;
        Http2Connection::Options h2{};
    };
    struct Connector {
        // Borrowed for acquire's duration. Must support coroutine destruction
        // while suspended (deadline, clear, shutdown or caller cancellation).
        async::Task<common::IoResult<void>> (*connect)(void *ctx, Http2ClientConnection &conn,
                                                       const HttpConnectionGroupKey &key) noexcept = nullptr;
        void *ctx = nullptr;
    };
    using ConnCountChangedCallback = void (*)(void *ctx, const HttpConnectionGroupKey &key, std::size_t total,
                                              std::size_t ready) noexcept;
    // Reports every failed dial, including those an unbounded acquire will
    // silently retry. retry_after is the backoff before the group dials again.
    using DialFailedCallback = void (*)(void *ctx, const HttpConnectionGroupKey &key, common::IoErr error,
                                        std::size_t consecutive_failures,
                                        std::chrono::milliseconds retry_after) noexcept;
    class Lease : public common::NonCopyable {
    public:
        Lease() noexcept = default;
        Lease(Lease &&other) noexcept;
        Lease &operator=(Lease &&other) noexcept;
        ~Lease();
        [[nodiscard]] bool valid() const noexcept { return entry_ != nullptr; }
        [[nodiscard]] Http2ClientConnection &connection() noexcept;
        // The reference is invalidated by index growth or another group erase.
        [[nodiscard]] const HttpConnectionGroupKey &key() const noexcept;
        [[nodiscard]] ClientHttp2Exchange open_exchange() noexcept;
        void reset() noexcept;

    private:
        friend class Http2ConnectionPoolCore;
        explicit Lease(Http2ConnectionPoolEntry &entry) noexcept : entry_(&entry) {}
        Http2ConnectionPoolEntry *entry_ = nullptr;
    };

    explicit Http2ConnectionPoolCore(event::EventLoop &loop) noexcept;
    Http2ConnectionPoolCore(event::EventLoop &loop, Options options) noexcept;
    ~Http2ConnectionPoolCore();
    [[nodiscard]] bool init() noexcept;
    // Values live in the coroutine frame, including when passed temporaries.
    // Zero only polls existing capacity and never starts a dial.
    [[nodiscard]] async::Task<common::IoResult<Lease>>
    acquire(HttpConnectionGroupKey key, Connector connector,
            std::chrono::milliseconds timeout = std::chrono::milliseconds::max()) noexcept;
    // Synchronous reuse-only fast path: takes a slot on an already usable
    // connection, or nothing. It never dials, waits, yields to queued waiters,
    // or creates a group, so it borrows the key and builds no coroutine frame.
    // Fall back to acquire() when it comes back empty.
    [[nodiscard]] std::optional<Lease> try_acquire(const HttpConnectionGroupKey &key) noexcept;
    void clear() noexcept;
    void shutdown() noexcept;
    // Wait for all entries, dials and acquires to leave; release leases first.
    [[nodiscard]] async::Task<void> join() noexcept;
    void set_external_shutdown_flag(const std::atomic<bool> *flag) noexcept { external_shutdown_flag_ = flag; }
    void clear_external_shutdown_flag() noexcept { external_shutdown_flag_ = nullptr; }
    // Synchronous, observation-only callback. The key is borrowed for the call.
    void set_conn_count_changed_callback(ConnCountChangedCallback cb, void *ctx) noexcept {
        count_cb_ = cb;
        count_ctx_ = ctx;
    }
    void clear_conn_count_changed_callback() noexcept {
        count_cb_ = nullptr;
        count_ctx_ = nullptr;
    }
    // Synchronous, observation-only callback. The key is borrowed for the call.
    void set_dial_failed_callback(DialFailedCallback cb, void *ctx) noexcept {
        dial_failed_cb_ = cb;
        dial_failed_ctx_ = ctx;
    }
    void clear_dial_failed_callback() noexcept {
        dial_failed_cb_ = nullptr;
        dial_failed_ctx_ = nullptr;
    }
    [[nodiscard]] event::EventLoop &loop() const noexcept { return *loop_; }
    [[nodiscard]] const Options &options() const noexcept { return options_; }
    [[nodiscard]] std::size_t connection_total() const noexcept { return conn_total_; }
    [[nodiscard]] std::size_t idle_total() const noexcept { return idle_total_; }
    [[nodiscard]] std::size_t group_count() const noexcept { return bucket_index_.size(); }
    [[nodiscard]] bool shutdown_requested() const noexcept;

private:
    friend class Http2PoolAcquireWaiter;
    friend class LocalHttp2ConnectionPoolSet;
    class DialGuard;
    class JoinAwaiter;
    struct DrainWaiter {
        using Callback = void (*)(DrainWaiter *) noexcept;
        Http2ConnectionPoolCore *pool_ = nullptr;
        DrainWaiter *next_ = nullptr;
        Callback cb_ = nullptr;
        void *ctx_ = nullptr;
        std::uint64_t target_epoch_ = 0;
        event::EventLoop::DeferEntry notify_{};
        bool linked_ = false;
        bool posted_ = false;

        static void on_defer(DrainWaiter *waiter) noexcept {
            waiter->posted_ = false;
            waiter->cb_(waiter);
        }
    };
    [[nodiscard]] bool is_drained() const noexcept { return conn_total_ == 0 && acquire_count_ == 0; }
    [[nodiscard]] std::uint64_t clear_epoch() const noexcept { return clear_epoch_; }
    [[nodiscard]] std::uint64_t min_active_epoch() const noexcept;
    [[nodiscard]] bool is_drained_before(std::uint64_t target_epoch) const noexcept;
    void add_drain_waiter(DrainWaiter &waiter) noexcept;
    void remove_drain_waiter(DrainWaiter &waiter) noexcept;
    static Options normalize_options(Options options) noexcept;
    Http2ConnectionPoolGroupBucket *get_bucket(const HttpConnectionGroupKey &key) noexcept;
    Http2ConnectionPoolEntry *allocate_entry(Http2ConnectionPoolGroupBucket &bucket) noexcept;
    void maybe_recycle_bucket(Http2ConnectionPoolGroupBucket &bucket) noexcept;
    void destroy_entry(Http2ConnectionPoolEntry &entry) noexcept;
    void finish_dial(Http2ConnectionPoolEntry &entry, bool success, bool defer_wake = false) noexcept;
    [[nodiscard]] bool can_dial_in_group(const Http2ConnectionPoolGroupBucket &bucket) const noexcept;
    bool can_dial(const Http2ConnectionPoolGroupBucket &bucket) const noexcept;
    [[nodiscard]] bool has_eligible_waiter(const Http2ConnectionPoolGroupBucket &bucket) const noexcept;
    [[nodiscard]] Http2ConnectionPoolEntry *
    find_global_eviction_victim(const Http2ConnectionPoolGroupBucket *skip_bucket = nullptr) noexcept;
    void maybe_evict_idle_for_global(const Http2ConnectionPoolGroupBucket *skip_bucket = nullptr) noexcept;
    Http2ConnectionPoolEntry *take_slot(Http2ConnectionPoolGroupBucket &bucket) noexcept;
    void release_slot(Http2ConnectionPoolEntry &entry) noexcept;
    void refresh_capacity(Http2ConnectionPoolEntry &entry) noexcept;
    void set_ready(Http2ConnectionPoolEntry &entry, bool ready) noexcept;
    std::chrono::milliseconds note_dial_failure(Http2ConnectionPoolGroupBucket &bucket, common::IoErr error) noexcept;
    void remove_idle(Http2ConnectionPoolEntry &entry) noexcept;
    void park_idle(Http2ConnectionPoolEntry &entry) noexcept;
    void park_unclaimed_idle(Http2ConnectionPoolGroupBucket &bucket) noexcept;
    void retire(Http2ConnectionPoolEntry &entry) noexcept;
    void schedule_maintenance(Http2ConnectionPoolEntry &entry) noexcept;
    static void maintain_entry(Http2ConnectionPoolEntry *entry) noexcept;
    static void on_capacity(void *ctx, Http2Connection &conn) noexcept;
    static void on_closed(void *ctx, Http2Connection &conn, common::IoErr reason) noexcept;
    void link_active_bucket(Http2ConnectionPoolGroupBucket &bucket) noexcept;
    void unlink_active_bucket(Http2ConnectionPoolGroupBucket &bucket) noexcept;
    void link_global_wait_bucket(Http2ConnectionPoolGroupBucket &bucket) noexcept;
    void unlink_global_wait_bucket(Http2ConnectionPoolGroupBucket &bucket) noexcept;
    void wake_waiters(Http2ConnectionPoolGroupBucket &bucket) noexcept;
    void wake_global_waiters() noexcept;
    void notify_count(Http2ConnectionPoolGroupBucket &bucket) noexcept;
    void notify_drained() noexcept;
    static void on_retry(Http2ConnectionPoolGroupBucket *bucket) noexcept;
    static void on_expiry(Http2ConnectionPoolCore *pool) noexcept;
    void arm_expiry() noexcept;
    void cancel_expiry() noexcept;

    static constexpr std::size_t kMaxFreeListCap = 64;
    [[nodiscard]] std::size_t free_list_cap() const noexcept {
        return options_.max_connections_total < kMaxFreeListCap ? options_.max_connections_total : kMaxFreeListCap;
    }

    event::EventLoop *loop_;
    const std::atomic<bool> *external_shutdown_flag_ = nullptr;
    bool shutdown_ = false;
    std::size_t conn_total_ = 0;
    std::size_t idle_total_ = 0;
    std::size_t acquire_count_ = 0;
    std::size_t global_evicting_count_ = 0;
    std::size_t global_waiter_count_ = 0;
    std::size_t global_wait_bucket_count_ = 0;
    HttpConnectionBucketIndex bucket_index_{};
    Http2ConnectionPoolGroupBucket *active_bucket_head_ = nullptr;
    Http2ConnectionPoolGroupBucket *active_bucket_tail_ = nullptr;
    Http2ConnectionPoolGroupBucket *global_wait_head_ = nullptr;
    Http2ConnectionPoolGroupBucket *global_wait_tail_ = nullptr;
    Http2PoolIdleList global_idle_{};
    event::EventLoop::TimerEntry expiry_timer_{};
    Http2ConnectionPoolGroupBucket *free_bucket_head_ = nullptr;
    Http2ConnectionPoolEntry *free_entry_head_ = nullptr;
    std::size_t free_bucket_count_ = 0;
    std::size_t free_entry_count_ = 0;
    std::uint64_t clear_epoch_ = 0;
    DrainWaiter *join_head_ = nullptr;
    ConnCountChangedCallback count_cb_ = nullptr;
    void *count_ctx_ = nullptr;
    DialFailedCallback dial_failed_cb_ = nullptr;
    void *dial_failed_ctx_ = nullptr;
    Options options_;
};

} // namespace fiber::http
#endif // FIBER_HTTP_HTTP2_CONNECTION_POOL_CORE_H
