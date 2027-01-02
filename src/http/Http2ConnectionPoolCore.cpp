#include <fiber/http/Http2ConnectionPoolCore.h>

#include <algorithm>
#include <coroutine>
#include <fiber/async/TaskSelect.h>
#include <fiber/async/WhenAny.h>
#include <limits>
#include <new>
#include <utility>

namespace fiber::http {
using PoolEntry = Http2ConnectionPoolEntry;
using EntryState = PoolEntry::State;
using IoErr = common::IoErr;
using Clock = std::chrono::steady_clock;

namespace {

[[nodiscard]] Clock::time_point saturating_add(Clock::time_point base, std::chrono::milliseconds delta) noexcept {
    if (delta <= std::chrono::milliseconds::zero()) {
        return base;
    }
    if (delta == std::chrono::milliseconds::max()) {
        return Clock::time_point::max();
    }
    const auto remaining_ms = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::time_point::max() - base);
    if (delta >= remaining_ms) {
        return Clock::time_point::max();
    }
    return base + std::chrono::duration_cast<Clock::duration>(delta);
}

} // namespace

// A waiter pins its bucket for the entire acquire, including a suspended dial.
// Signaling never dequeues it, so a later acquire cannot steal its turn.
class Http2PoolAcquireWaiter {
public:
    Http2PoolAcquireWaiter(Http2ConnectionPoolCore &pool, Http2ConnectionPoolGroupBucket &bucket,
                           Clock::time_point deadline) noexcept :
        pool_(pool), bucket_(bucket), epoch_(pool.clear_epoch_) {
        prev_ = bucket.wait_tail_;
        if (prev_)
            prev_->next_ = this;
        else
            bucket.wait_head_ = this;
        bucket.wait_tail_ = this;
        ++pool_.acquire_count_;
        if (deadline != Clock::time_point::max()) {
            pool_.loop()
                    .post_at<Http2PoolAcquireWaiter, &Http2PoolAcquireWaiter::timer_,
                             &Http2PoolAcquireWaiter::on_timeout>(deadline, *this);
        }
    }
    ~Http2PoolAcquireWaiter() {
        set_waiting_global(false);
        stop_waiting();
        if (timer_.is_in_heap())
            pool_.loop().cancel<Http2PoolAcquireWaiter, &Http2PoolAcquireWaiter::timer_>(*this);
        if (prev_)
            prev_->next_ = next_;
        else
            bucket_.wait_head_ = next_;
        if (next_)
            next_->prev_ = prev_;
        else
            bucket_.wait_tail_ = prev_;
        --pool_.acquire_count_;
        pool_.wake_waiters(bucket_);
        if (!pool_.has_eligible_waiter(bucket_)) {
            pool_.park_unclaimed_idle(bucket_);
            pool_.maybe_evict_idle_for_global();
        }
        pool_.maybe_recycle_bucket(bucket_);
        if (pool_.conn_total_ < pool_.options_.max_connections_total && pool_.global_wait_head_ != nullptr) {
            pool_.wake_global_waiters();
        }
        pool_.notify_drained();
    }
    class Awaiter {
    public:
        explicit Awaiter(Http2PoolAcquireWaiter &waiter) noexcept : waiter_(waiter) {}
        ~Awaiter() { waiter_.stop_waiting(); }
        bool await_ready() const noexcept { return completed(); }
        bool await_suspend(std::coroutine_handle<> handle) noexcept {
            waiter_.handle_ = handle;
            return true;
        }
        IoErr await_resume() noexcept {
            waiter_.signaled_ = false;
            return waiter_.result_;
        }
        bool completed() const noexcept { return waiter_.signaled_ || waiter_.result_ != IoErr::None; }

    private:
        Http2PoolAcquireWaiter &waiter_;
    };
    Awaiter wait() noexcept { return Awaiter(*this); }
    void signal(IoErr result = IoErr::None) noexcept {
        if (result != IoErr::None)
            result_ = result;
        signaled_ = true;
        if (handle_ && !posted_) {
            posted_ = true;
            pool_.loop()
                    .post_local<Http2PoolAcquireWaiter, &Http2PoolAcquireWaiter::notify_,
                                &Http2PoolAcquireWaiter::resume>(*this);
        }
    }
    bool has_turn() const noexcept {
        for (auto *waiter = bucket_.wait_head_; waiter != this; waiter = waiter->next_) {
            if (!waiter->dialing_ && waiter->result_ == IoErr::None)
                return false;
        }
        return true;
    }
    void stop_waiting() noexcept {
        if (posted_) {
            pool_.loop().cancel<Http2PoolAcquireWaiter, &Http2PoolAcquireWaiter::notify_>(*this);
            posted_ = false;
        }
        handle_ = {};
    }
    void set_waiting_global(bool waiting) noexcept {
        if (waiting_global_ == waiting)
            return;
        waiting_global_ = waiting;
        if (waiting) {
            ++pool_.global_waiter_count_;
            if (bucket_.global_waiter_count_++ == 0) {
                pool_.link_global_wait_bucket(bucket_);
            }
        } else {
            --pool_.global_waiter_count_;
            FIBER_ASSERT(bucket_.global_waiter_count_ > 0);
            if (--bucket_.global_waiter_count_ == 0 && bucket_.global_wait_linked_) {
                pool_.unlink_global_wait_bucket(bucket_);
            }
        }
    }
    static void resume(Http2PoolAcquireWaiter *waiter) noexcept {
        waiter->posted_ = false;
        auto handle = std::exchange(waiter->handle_, {});
        if (handle)
            handle.resume();
    }
    static void on_timeout(Http2PoolAcquireWaiter *waiter) noexcept { waiter->signal(IoErr::TimedOut); }

    Http2ConnectionPoolCore &pool_;
    Http2ConnectionPoolGroupBucket &bucket_;
    std::uint64_t epoch_ = 0;
    Http2PoolAcquireWaiter *prev_ = nullptr;
    Http2PoolAcquireWaiter *next_ = nullptr;
    std::coroutine_handle<> handle_{};
    event::EventLoop::TimerEntry timer_{};
    event::EventLoop::DeferEntry notify_{};
    IoErr result_ = IoErr::None;
    bool signaled_ = false;
    bool posted_ = false;
    bool dialing_ = false;
    bool waiting_global_ = false;
};

class Http2ConnectionPoolCore::DialGuard {
public:
    explicit DialGuard(PoolEntry &entry) noexcept : entry_(&entry) {}
    ~DialGuard() {
        if (entry_)
            entry_->pool_->finish_dial(*entry_, false);
    }
    void finish(bool success, bool defer_wake = false) noexcept {
        auto *entry = std::exchange(entry_, nullptr);
        entry->pool_->finish_dial(*entry, success, defer_wake);
    }

private:
    PoolEntry *entry_;
};

class Http2ConnectionPoolCore::JoinAwaiter {
public:
    explicit JoinAwaiter(Http2ConnectionPoolCore &pool) noexcept : pool_(pool) {}
    ~JoinAwaiter() { pool_.remove_drain_waiter(waiter_); }
    bool await_ready() const noexcept { return pool_.is_drained(); }
    void await_suspend(std::coroutine_handle<> handle) noexcept {
        handle_ = handle;
        waiter_.cb_ = &JoinAwaiter::on_drained;
        waiter_.ctx_ = this;
        pool_.add_drain_waiter(waiter_);
    }
    void await_resume() const noexcept {}
    static void on_drained(DrainWaiter *waiter) noexcept {
        auto *self = static_cast<JoinAwaiter *>(waiter->ctx_);
        auto handle = std::exchange(self->handle_, {});
        handle.resume();
    }

    Http2ConnectionPoolCore &pool_;
    DrainWaiter waiter_{};
    std::coroutine_handle<> handle_{};
};

void Http2ConnectionPoolCore::add_drain_waiter(DrainWaiter &waiter) noexcept {
    FIBER_ASSERT(loop_->in_loop());
    FIBER_ASSERT(!waiter.linked_ && !waiter.posted_);
    FIBER_ASSERT(waiter.cb_ != nullptr);
    waiter.pool_ = this;
    waiter.next_ = join_head_;
    join_head_ = &waiter;
    waiter.linked_ = true;
}

void Http2ConnectionPoolCore::remove_drain_waiter(DrainWaiter &waiter) noexcept {
    if (waiter.linked_) {
        auto **pos = &join_head_;
        while (*pos != &waiter)
            pos = &(*pos)->next_;
        *pos = waiter.next_;
        waiter.next_ = nullptr;
        waiter.linked_ = false;
    }
    if (waiter.posted_) {
        loop_->cancel<DrainWaiter, &DrainWaiter::notify_>(waiter);
        waiter.posted_ = false;
    }
}

Http2ConnectionPoolCore::Lease::Lease(Lease &&other) noexcept : entry_(std::exchange(other.entry_, nullptr)) {}
Http2ConnectionPoolCore::Lease &Http2ConnectionPoolCore::Lease::operator=(Lease &&other) noexcept {
    if (this != &other) {
        reset();
        entry_ = std::exchange(other.entry_, nullptr);
    }
    return *this;
}
Http2ConnectionPoolCore::Lease::~Lease() { reset(); }
Http2ClientConnection &Http2ConnectionPoolCore::Lease::connection() noexcept {
    FIBER_ASSERT(entry_);
    return entry_->connection();
}
const HttpConnectionGroupKey &Http2ConnectionPoolCore::Lease::key() const noexcept {
    FIBER_ASSERT(entry_);
    return *entry_->pool_->bucket_index_.key_at(entry_->bucket_->slot_index());
}
ClientHttp2Exchange Http2ConnectionPoolCore::Lease::open_exchange() noexcept { return connection().open_exchange(); }
void Http2ConnectionPoolCore::Lease::reset() noexcept {
    if (auto *entry = std::exchange(entry_, nullptr))
        entry->pool_->release_slot(*entry);
}

Http2ConnectionPoolCore::Options Http2ConnectionPoolCore::normalize_options(Options options) noexcept {
    FIBER_ASSERT(options.idle_timeout > std::chrono::milliseconds::zero());
    FIBER_ASSERT(options.max_connections_per_group >= 1);
    FIBER_ASSERT(options.max_connections_total >= 1);
    FIBER_ASSERT(options.max_concurrent_dials_per_group >= 1);
    FIBER_ASSERT(options.max_idle_total <= options.max_connections_total);
    FIBER_ASSERT(options.dial_retry_backoff > std::chrono::milliseconds::zero());
    FIBER_ASSERT(options.max_dial_retry_backoff >= options.dial_retry_backoff);
    // A zero limit would park the group's connections with no budget before
    // the peer's SETTINGS and none after it.
    FIBER_ASSERT(options.local_concurrent_streams_limit >= 1);
    return options;
}
Http2ConnectionPoolCore::Http2ConnectionPoolCore(event::EventLoop &loop) noexcept :
    Http2ConnectionPoolCore(loop, Options{}) {}
Http2ConnectionPoolCore::Http2ConnectionPoolCore(event::EventLoop &loop, Options options) noexcept :
    loop_(&loop), options_(normalize_options(options)) {}
Http2ConnectionPoolCore::~Http2ConnectionPoolCore() {
    FIBER_ASSERT(conn_total_ == 0 && acquire_count_ == 0 && join_head_ == nullptr);
    FIBER_ASSERT(global_evicting_count_ == 0 && global_waiter_count_ == 0 && global_wait_bucket_count_ == 0);
    FIBER_ASSERT(bucket_index_.empty() && active_bucket_head_ == nullptr && global_wait_head_ == nullptr &&
                 global_idle_.empty());
    FIBER_ASSERT(!expiry_timer_.is_in_heap());
    while (free_entry_head_) {
        auto *entry = free_entry_head_;
        free_entry_head_ = entry->next_free_;
        delete entry;
    }
    while (free_bucket_head_) {
        auto *bucket = free_bucket_head_;
        free_bucket_head_ = bucket->next_free_;
        delete bucket;
    }
}
bool Http2ConnectionPoolCore::init() noexcept { return bucket_index_.init(options_.initial_group_capacity); }
bool Http2ConnectionPoolCore::shutdown_requested() const noexcept {
    return shutdown_ || (external_shutdown_flag_ && external_shutdown_flag_->load(std::memory_order_relaxed));
}

void Http2ConnectionPoolCore::link_active_bucket(Http2ConnectionPoolGroupBucket &bucket) noexcept {
    FIBER_ASSERT(!bucket.active_linked_);
    bucket.active_prev_ = active_bucket_tail_;
    bucket.active_next_ = nullptr;
    if (active_bucket_tail_)
        active_bucket_tail_->active_next_ = &bucket;
    else
        active_bucket_head_ = &bucket;
    active_bucket_tail_ = &bucket;
    bucket.active_linked_ = true;
}

void Http2ConnectionPoolCore::unlink_active_bucket(Http2ConnectionPoolGroupBucket &bucket) noexcept {
    if (!bucket.active_linked_)
        return;
    if (bucket.active_prev_)
        bucket.active_prev_->active_next_ = bucket.active_next_;
    else
        active_bucket_head_ = bucket.active_next_;
    if (bucket.active_next_)
        bucket.active_next_->active_prev_ = bucket.active_prev_;
    else
        active_bucket_tail_ = bucket.active_prev_;
    bucket.active_prev_ = nullptr;
    bucket.active_next_ = nullptr;
    bucket.active_linked_ = false;
}

void Http2ConnectionPoolCore::link_global_wait_bucket(Http2ConnectionPoolGroupBucket &bucket) noexcept {
    FIBER_ASSERT(!bucket.global_wait_linked_);
    bucket.global_wait_prev_ = global_wait_tail_;
    bucket.global_wait_next_ = nullptr;
    if (global_wait_tail_)
        global_wait_tail_->global_wait_next_ = &bucket;
    else
        global_wait_head_ = &bucket;
    global_wait_tail_ = &bucket;
    bucket.global_wait_linked_ = true;
    ++global_wait_bucket_count_;
}

void Http2ConnectionPoolCore::unlink_global_wait_bucket(Http2ConnectionPoolGroupBucket &bucket) noexcept {
    if (!bucket.global_wait_linked_)
        return;
    if (bucket.global_wait_prev_)
        bucket.global_wait_prev_->global_wait_next_ = bucket.global_wait_next_;
    else
        global_wait_head_ = bucket.global_wait_next_;
    if (bucket.global_wait_next_)
        bucket.global_wait_next_->global_wait_prev_ = bucket.global_wait_prev_;
    else
        global_wait_tail_ = bucket.global_wait_prev_;
    bucket.global_wait_prev_ = nullptr;
    bucket.global_wait_next_ = nullptr;
    bucket.global_wait_linked_ = false;
    FIBER_ASSERT(global_wait_bucket_count_ > 0);
    --global_wait_bucket_count_;
}

Http2ConnectionPoolGroupBucket *Http2ConnectionPoolCore::get_bucket(const HttpConnectionGroupKey &key) noexcept {
    if (auto ref = bucket_index_.find(key))
        return static_cast<Http2ConnectionPoolGroupBucket *>(ref.bucket);
    auto *bucket = free_bucket_head_;
    if (bucket) {
        free_bucket_head_ = bucket->next_free_;
        --free_bucket_count_;
    } else {
        bucket = new (std::nothrow) Http2ConnectionPoolGroupBucket();
    }
    if (!bucket)
        return nullptr;
    bucket->pool_ = this;
    bucket->next_free_ = nullptr;
    bucket->dial_failures_ = 0;
    bucket->global_waiter_count_ = 0;
    if (bucket_index_.insert(key, *bucket) != IoErr::None) {
        if (free_bucket_count_ < free_list_cap()) {
            bucket->next_free_ = free_bucket_head_;
            free_bucket_head_ = bucket;
            ++free_bucket_count_;
        } else {
            delete bucket;
        }
        return nullptr;
    }
    link_active_bucket(*bucket);
    return bucket;
}
void Http2ConnectionPoolCore::maybe_recycle_bucket(Http2ConnectionPoolGroupBucket &bucket) noexcept {
    if (bucket.total_count_ || bucket.connecting_count_ || bucket.wait_head_)
        return;
    FIBER_ASSERT(bucket.all_.empty() && bucket.ready_.empty());
    FIBER_ASSERT(bucket.global_waiter_count_ == 0 && !bucket.global_wait_linked_);
    if (bucket.retry_timer_.is_in_heap()) {
        loop_->cancel<Http2ConnectionPoolGroupBucket, &Http2ConnectionPoolGroupBucket::retry_timer_>(bucket);
    }
    unlink_active_bucket(bucket);
    bucket_index_.erase(bucket.slot_index());
    if (free_bucket_count_ < free_list_cap()) {
        bucket.next_free_ = free_bucket_head_;
        free_bucket_head_ = &bucket;
        ++free_bucket_count_;
    } else {
        delete &bucket;
    }
}
PoolEntry *Http2ConnectionPoolCore::allocate_entry(Http2ConnectionPoolGroupBucket &bucket) noexcept {
    auto *entry = free_entry_head_;
    if (entry) {
        free_entry_head_ = entry->next_free_;
        --free_entry_count_;
    } else {
        entry = new (std::nothrow) PoolEntry();
    }
    if (!entry)
        return nullptr;
    entry->pool_ = this;
    entry->bucket_ = &bucket;
    entry->next_free_ = nullptr;
    entry->state_ = EntryState::Connecting;
    entry->dialing_ = true;
    entry->abort_connection_ = false;
    entry->global_eviction_ = false;
    entry->served_streams_ = 0;
    entry->epoch_ = clear_epoch_;
    entry->capacity_cache_ = 0;
    Http2Connection::Options h2 = options_.h2;
    // The pool's per-connection stream budget overrides whatever the caller
    // left in the h2 options: it is the connection's pre-SETTINGS assumption
    // and its permanent clamp in one.
    h2.local_concurrent_streams_limit = options_.local_concurrent_streams_limit;
    entry->construct_connection(*loop_, h2);
    entry->connection().stream_gate().set_capacity_callback(&Http2ConnectionPoolCore::on_capacity, entry);
    entry->connection().close_gate().add_observer(entry->closed_observer_, &Http2ConnectionPoolCore::on_closed, entry);
    bucket.all_.push_back(*entry);
    ++bucket.total_count_;
    ++bucket.connecting_count_;
    ++conn_total_;
    notify_count(bucket);
    return entry;
}
bool Http2ConnectionPoolCore::can_dial_in_group(const Http2ConnectionPoolGroupBucket &bucket) const noexcept {
    return !bucket.retry_timer_.is_in_heap() && bucket.total_count_ < options_.max_connections_per_group &&
           bucket.connecting_count_ < options_.max_concurrent_dials_per_group;
}
bool Http2ConnectionPoolCore::can_dial(const Http2ConnectionPoolGroupBucket &bucket) const noexcept {
    return can_dial_in_group(bucket) && conn_total_ < options_.max_connections_total;
}
bool Http2ConnectionPoolCore::has_eligible_waiter(const Http2ConnectionPoolGroupBucket &bucket) const noexcept {
    for (auto *waiter = bucket.wait_head_; waiter; waiter = waiter->next_) {
        if (!waiter->dialing_ && waiter->result_ == IoErr::None)
            return true;
    }
    return false;
}
PoolEntry *
Http2ConnectionPoolCore::find_global_eviction_victim(const Http2ConnectionPoolGroupBucket *skip_bucket) noexcept {
    for (auto *entry = global_idle_.front(); entry; entry = global_idle_.next_of(*entry)) {
        if (entry->bucket_ != skip_bucket)
            return entry;
    }
    return nullptr;
}
void Http2ConnectionPoolCore::maybe_evict_idle_for_global(const Http2ConnectionPoolGroupBucket *skip_bucket) noexcept {
    if (shutdown_requested())
        return;
    while (conn_total_ >= options_.max_connections_total && global_evicting_count_ < global_waiter_count_) {
        auto *victim = find_global_eviction_victim(skip_bucket);
        if (!victim)
            break;
        FIBER_ASSERT(!victim->global_eviction_);
        victim->global_eviction_ = true;
        ++global_evicting_count_;
        retire(*victim);
    }
}

std::optional<Http2ConnectionPoolCore::Lease>
Http2ConnectionPoolCore::try_acquire(const HttpConnectionGroupKey &key) noexcept {
    FIBER_ASSERT(loop_->in_loop());
    if (shutdown_requested())
        return std::nullopt;
    auto ref = bucket_index_.find(key);
    if (!ref)
        return std::nullopt;
    auto &bucket = *static_cast<Http2ConnectionPoolGroupBucket *>(ref.bucket);
    // Queued waiters own the capacity that is about to be freed.
    if (bucket.wait_head_)
        return std::nullopt;
    if (auto *entry = take_slot(bucket))
        return Lease(*entry);
    return std::nullopt;
}

async::Task<common::IoResult<Http2ConnectionPoolCore::Lease>>
Http2ConnectionPoolCore::acquire(HttpConnectionGroupKey key, Connector connector,
                                 std::chrono::milliseconds timeout) noexcept {
    FIBER_ASSERT(loop_->in_loop());
    if (shutdown_requested())
        co_return std::unexpected(IoErr::Canceled);
    const bool poll = timeout <= std::chrono::milliseconds::zero();
    if (poll) {
        auto ref = bucket_index_.find(key);
        if (!ref)
            co_return std::unexpected(IoErr::Busy);
        auto &bucket = *static_cast<Http2ConnectionPoolGroupBucket *>(ref.bucket);
        if (!bucket.wait_head_) {
            if (auto *entry = take_slot(bucket))
                co_return Lease(*entry);
        }
        co_return std::unexpected(IoErr::Busy);
    }
    const auto deadline = saturating_add(loop_->now(), timeout);
    auto *bucket = get_bucket(key);
    if (!bucket)
        co_return std::unexpected(IoErr::NoMem);
    // A reusable connection with no queued competitors never arms a timer or
    // links a waiter on the request hot path.
    if (!bucket->wait_head_) {
        if (auto *entry = take_slot(*bucket))
            co_return Lease(*entry);
    }
    Http2PoolAcquireWaiter waiter(*this, *bucket, deadline);
    for (;;) {
        waiter.set_waiting_global(false);
        if (shutdown_requested())
            co_return std::unexpected(IoErr::Canceled);
        if (waiter.result_ != IoErr::None)
            co_return std::unexpected(waiter.result_);
        if (deadline != Clock::time_point::max() && loop_->now() >= deadline)
            co_return std::unexpected(IoErr::TimedOut);
        if (waiter.has_turn()) {
            if (auto *entry = take_slot(*bucket))
                co_return Lease(*entry);
            if (!poll) {
                if (can_dial(*bucket)) {
                    if (!connector.connect)
                        co_return std::unexpected(IoErr::Invalid);
                    auto *entry = allocate_entry(*bucket);
                    if (!entry)
                        co_return std::unexpected(IoErr::NoMem);
                    DialGuard guard(*entry);
                    waiter.dialing_ = true;
                    waiter.signaled_ = false;
                    wake_waiters(*bucket);
                    auto result = co_await async::when_any(
                            [&]() { return connector.connect(connector.ctx, entry->connection(), key).select(); },
                            [&]() { return waiter.wait(); });
                    IoErr dial_error = IoErr::None;
                    if (!result.is<0>())
                        dial_error = waiter.result_ != IoErr::None ? waiter.result_ : IoErr::Canceled;
                    else if (!result.get<0>())
                        dial_error = result.get<0>().error();
                    bool success = dial_error == IoErr::None && waiter.result_ == IoErr::None &&
                                   !shutdown_requested() && entry->state_ == EntryState::Connecting;
                    // A connector must actually start the client session before returning success.
                    const auto state = entry->connection().http2().state();
                    if (success && state != Http2Connection::State::Start && state != Http2Connection::State::Running) {
                        success = false;
                        dial_error = IoErr::Invalid;
                    }
                    // Defer waking queued waiters until after the dial owner
                    // takes its own slot (keeping waiter.dialing_ = true so
                    // has_eligible_waiter ignores the departing dial owner).
                    guard.finish(success, true);
                    if (success) {
                        // The dial owner gets first use; queued callers share the remainder.
                        auto *taken = take_slot(*bucket);
                        if (taken != entry && entry->state_ == EntryState::Ready && entry->active_leases_ == 0 &&
                            (shutdown_requested() || !entry->ready_hook_.linked() || !has_eligible_waiter(*bucket))) {
                            park_idle(*entry);
                            if (entry->idle_hook_.linked() &&
                                (!entry->ready_hook_.linked() || !has_eligible_waiter(*bucket))) {
                                maybe_evict_idle_for_global();
                            }
                        }
                        if (taken)
                            co_return Lease(*taken);
                        waiter.dialing_ = false;
                        wake_waiters(*bucket);
                    } else {
                        waiter.dialing_ = false;
                        if (waiter.result_ == IoErr::None && !shutdown_requested()) {
                            // Nobody is going to see this error otherwise: an unbounded
                            // acquire just keeps retrying behind the backoff.
                            const auto retry_after = note_dial_failure(*bucket, dial_error);
                            if (!bucket->retry_timer_.is_in_heap()) {
                                loop_->post_at<Http2ConnectionPoolGroupBucket,
                                               &Http2ConnectionPoolGroupBucket::retry_timer_,
                                               &Http2ConnectionPoolCore::on_retry>(
                                        saturating_add(loop_->now(), retry_after), *bucket);
                            }
                        }
                        wake_waiters(*bucket);
                    }
                    continue;
                }
                if (can_dial_in_group(*bucket) && conn_total_ >= options_.max_connections_total) {
                    if (!connector.connect)
                        co_return std::unexpected(IoErr::Invalid);
                    waiter.set_waiting_global(true);
                    maybe_evict_idle_for_global(bucket);
                }
            }
        }
        if (poll)
            co_return std::unexpected(IoErr::Busy);
        (void) co_await waiter.wait();
    }
}

void Http2ConnectionPoolCore::finish_dial(PoolEntry &entry, bool success, bool defer_wake) noexcept {
    FIBER_ASSERT(entry.dialing_);
    entry.dialing_ = false;
    --entry.bucket_->connecting_count_;
    if (success) {
        entry.bucket_->dial_failures_ = 0;
        if (entry.bucket_->retry_timer_.is_in_heap()) {
            loop_->cancel<Http2ConnectionPoolGroupBucket, &Http2ConnectionPoolGroupBucket::retry_timer_>(
                    *entry.bucket_);
        }
        entry.state_ = EntryState::Ready;
        refresh_capacity(entry);
    } else {
        entry.abort_connection_ = true;
        retire(entry);
    }
    if (!defer_wake) {
        wake_waiters(*entry.bucket_);
    }
    if (entry.idle_hook_.linked() && (!entry.ready_hook_.linked() || !has_eligible_waiter(*entry.bucket_)))
        maybe_evict_idle_for_global();
}
void Http2ConnectionPoolCore::set_ready(PoolEntry &entry, bool ready) noexcept {
    if (ready == entry.ready_hook_.linked())
        return;
    auto &bucket = *entry.bucket_;
    if (ready) {
        bucket.ready_.push_front(entry);
        ++bucket.ready_count_;
    } else {
        bucket.ready_.erase(entry);
        --bucket.ready_count_;
    }
    notify_count(bucket);
}
std::chrono::milliseconds Http2ConnectionPoolCore::note_dial_failure(Http2ConnectionPoolGroupBucket &bucket,
                                                                     IoErr error) noexcept {
    auto backoff = options_.dial_retry_backoff;
    const auto max_backoff = options_.max_dial_retry_backoff;
    for (std::size_t i = 0; i < bucket.dial_failures_ && backoff < max_backoff; ++i) {
        if (backoff > max_backoff - backoff) {
            backoff = max_backoff;
            break;
        }
        backoff += backoff;
    }
    if (bucket.dial_failures_ != std::numeric_limits<std::size_t>::max()) {
        ++bucket.dial_failures_;
    }
    if (dial_failed_cb_) {
        dial_failed_cb_(dial_failed_ctx_, *bucket_index_.key_at(bucket.slot_index()), error, bucket.dial_failures_,
                        backoff);
    }
    return backoff;
}
void Http2ConnectionPoolCore::refresh_capacity(PoolEntry &entry) noexcept {
    if (entry.state_ != EntryState::Ready)
        return;
    const auto &conn = entry.connection().http2();
    const auto status = conn.local_stream_attach_status();
    if (status != IoErr::None && status != IoErr::Busy) {
        retire(entry);
        return;
    }
    // The connection budget already carries the pool's per-connection limit:
    // it was forwarded into the h2 options at construction.
    entry.capacity_cache_ = static_cast<std::size_t>(conn.peer_max_concurrent_streams());
    set_ready(entry, entry.active_leases_ < entry.capacity_cache_ && status == IoErr::None);
    if (entry.state_ == EntryState::Ready && entry.active_leases_ == 0 && !entry.ready_hook_.linked() &&
        !entry.idle_hook_.linked() && !shutdown_requested()) {
        park_idle(entry);
        if (entry.idle_hook_.linked())
            maybe_evict_idle_for_global();
    }
}
PoolEntry *Http2ConnectionPoolCore::take_slot(Http2ConnectionPoolGroupBucket &bucket) noexcept {
    while (auto *entry = bucket.ready_.front()) {
        // refresh_capacity() is the only writer of ready_, and it only ever
        // links a Ready entry, so it always makes progress on this list.
        FIBER_ASSERT(entry->state_ == EntryState::Ready);
        refresh_capacity(*entry);
        if (!entry->ready_hook_.linked())
            continue;
        remove_idle(*entry);
        ++entry->active_leases_;
        if (entry->active_leases_ >= entry->capacity_cache_)
            set_ready(*entry, false);
        return entry;
    }
    return nullptr;
}
void Http2ConnectionPoolCore::release_slot(PoolEntry &entry) noexcept {
    FIBER_ASSERT(loop_->in_loop() && entry.active_leases_ > 0);
    --entry.active_leases_;
    if (entry.served_streams_ != UINT64_MAX)
        ++entry.served_streams_;
    if (shutdown_requested() ||
        (options_.max_streams_lifetime && entry.served_streams_ >= options_.max_streams_lifetime)) {
        retire(entry);
    } else {
        refresh_capacity(entry);
    }
    if (entry.active_leases_ == 0) {
        if (entry.state_ == EntryState::Ready) {
            if (shutdown_requested() || !entry.ready_hook_.linked() || !has_eligible_waiter(*entry.bucket_))
                park_idle(entry);
        } else {
            schedule_maintenance(entry);
        }
    }
    wake_waiters(*entry.bucket_);
    if (entry.idle_hook_.linked() && (!entry.ready_hook_.linked() || !has_eligible_waiter(*entry.bucket_)))
        maybe_evict_idle_for_global();
}
void Http2ConnectionPoolCore::remove_idle(PoolEntry &entry) noexcept {
    if (!entry.idle_hook_.linked())
        return;
    global_idle_.erase(entry);
    --idle_total_;
    if (global_idle_.empty())
        cancel_expiry();
}
void Http2ConnectionPoolCore::park_idle(PoolEntry &entry) noexcept {
    FIBER_ASSERT(entry.active_leases_ == 0 && entry.state_ == EntryState::Ready);
    if (entry.idle_hook_.linked())
        return;
    entry.idle_since_ = loop_->now();
    global_idle_.push_back(entry);
    ++idle_total_;
    while (idle_total_ > options_.max_idle_total)
        retire(*global_idle_.front());
    arm_expiry();
}
void Http2ConnectionPoolCore::park_unclaimed_idle(Http2ConnectionPoolGroupBucket &bucket) noexcept {
    if (shutdown_requested())
        return;
    const bool has_waiter = has_eligible_waiter(bucket);
    for (auto *entry = bucket.all_.front(); entry; entry = bucket.all_.next_of(*entry)) {
        if (entry->state_ == EntryState::Ready && entry->active_leases_ == 0 && !entry->idle_hook_.linked()) {
            if (!has_waiter || !entry->ready_hook_.linked())
                park_idle(*entry);
        }
    }
}
void Http2ConnectionPoolCore::retire(PoolEntry &entry) noexcept {
    set_ready(entry, false);
    remove_idle(entry);
    if (entry.state_ != EntryState::Closed)
        entry.state_ = EntryState::Draining;
    if (!entry.active_leases_ && !entry.dialing_)
        schedule_maintenance(entry);
}
void Http2ConnectionPoolCore::schedule_maintenance(PoolEntry &entry) noexcept {
    if (entry.maintenance_posted_)
        return;
    entry.maintenance_posted_ = true;
    loop_->post_local<PoolEntry, &PoolEntry::maintenance_entry_, &Http2ConnectionPoolCore::maintain_entry>(entry);
}
void Http2ConnectionPoolCore::maintain_entry(PoolEntry *entry) noexcept {
    entry->maintenance_posted_ = false;
    if (entry->active_leases_ || entry->dialing_)
        return;
    if (entry->state_ == EntryState::Closed) {
        entry->pool_->destroy_entry(*entry);
        return;
    }
    if (entry->state_ != EntryState::Draining)
        return;
    auto &client = entry->connection();
    if (entry->abort_connection_ || client.http2().state() == Http2Connection::State::Init)
        client.shutdown();
    else
        client.http2().graceful_shutdown();
}
void Http2ConnectionPoolCore::on_capacity(void *ctx, Http2Connection & /*unused*/) noexcept {
    auto &entry = *static_cast<PoolEntry *>(ctx);
    if (entry.dialing_ || entry.state_ != EntryState::Ready)
        return;
    entry.pool_->refresh_capacity(entry);
    entry.pool_->wake_waiters(*entry.bucket_);
}
void Http2ConnectionPoolCore::on_closed(void *ctx, Http2Connection & /*unused*/, IoErr /*unused*/) noexcept {
    auto &entry = *static_cast<PoolEntry *>(ctx);
    entry.state_ = EntryState::Closed;
    entry.pool_->retire(entry);
    entry.pool_->wake_waiters(*entry.bucket_);
}
void Http2ConnectionPoolCore::destroy_entry(PoolEntry &entry) noexcept {
    FIBER_ASSERT(entry.state_ == EntryState::Closed && !entry.active_leases_ && !entry.dialing_);
    FIBER_ASSERT(entry.connection().close_gate().closed());
    auto &bucket = *entry.bucket_;
    entry.connection().stream_gate().clear_capacity_callback();
    entry.destroy_connection();
    bucket.all_.erase(entry);
    if (entry.global_eviction_) {
        entry.global_eviction_ = false;
        FIBER_ASSERT(global_evicting_count_ > 0);
        --global_evicting_count_;
    }
    --bucket.total_count_;
    const bool global_limit_was_binding = conn_total_ >= options_.max_connections_total;
    --conn_total_;
    entry.bucket_ = nullptr;
    entry.state_ = EntryState::Free;
    if (free_entry_count_ < free_list_cap()) {
        entry.next_free_ = free_entry_head_;
        free_entry_head_ = &entry;
        ++free_entry_count_;
    } else {
        delete &entry;
    }
    notify_count(bucket);
    wake_waiters(bucket);
    maybe_recycle_bucket(bucket);
    // Wake queued global-limit waiters fairly in FIFO order when a global slot
    // opens up, avoiding full-table scans and thundering-herd wakes.
    if (global_limit_was_binding)
        wake_global_waiters();
    notify_drained();
}
void Http2ConnectionPoolCore::wake_waiters(Http2ConnectionPoolGroupBucket &bucket) noexcept {
    if (shutdown_requested() || !bucket.wait_head_)
        return;
    std::size_t ready_slots = 0;
    for (auto *entry = bucket.ready_.front(); entry; entry = bucket.ready_.next_of(*entry)) {
        if (entry->capacity_cache_ > entry->active_leases_) {
            ready_slots += entry->capacity_cache_ - entry->active_leases_;
        }
    }
    if (ready_slots != 0) {
        for (auto *waiter = bucket.wait_head_; waiter && ready_slots != 0; waiter = waiter->next_) {
            if (waiter->dialing_ || waiter->result_ != IoErr::None)
                continue;
            // Count already-signaled waiters against ready_slots so we do not
            // over-wake more waiters than available stream capacity.
            if (!waiter->signaled_) {
                waiter->signal();
            }
            --ready_slots;
        }
        return;
    }

    const bool can_dial_now = can_dial(bucket);
    const bool can_request_eviction = !can_dial_now && can_dial_in_group(bucket) &&
                                      conn_total_ >= options_.max_connections_total &&
                                      find_global_eviction_victim(&bucket) != nullptr;
    if (!can_dial_now && !can_request_eviction)
        return;
    for (auto *waiter = bucket.wait_head_; waiter; waiter = waiter->next_) {
        if (waiter->dialing_ || waiter->result_ != IoErr::None)
            continue;
        if (!can_dial_now && waiter->waiting_global_ && global_evicting_count_ >= global_waiter_count_)
            return;
        waiter->signal();
        break;
    }
}
void Http2ConnectionPoolCore::wake_global_waiters() noexcept {
    if (shutdown_requested() || global_wait_head_ == nullptr || conn_total_ >= options_.max_connections_total)
        return;
    std::size_t available_slots = options_.max_connections_total - conn_total_;
    std::size_t remaining = global_wait_bucket_count_;
    while (available_slots != 0 && remaining != 0) {
        auto *bucket = global_wait_head_;
        FIBER_ASSERT(bucket != nullptr);
        // Round-robin rotation keeps global dial admission fair across groups.
        if (global_wait_head_ != global_wait_tail_) {
            unlink_global_wait_bucket(*bucket);
            link_global_wait_bucket(*bucket);
        }
        --remaining;
        if (!can_dial(*bucket))
            continue;
        for (auto *waiter = bucket->wait_head_; waiter; waiter = waiter->next_) {
            if (waiter->dialing_ || waiter->result_ != IoErr::None)
                continue;
            if (!waiter->signaled_) {
                waiter->signal();
            }
            --available_slots;
            break;
        }
    }
}
void Http2ConnectionPoolCore::notify_count(Http2ConnectionPoolGroupBucket &bucket) noexcept {
    if (count_cb_)
        count_cb_(count_ctx_, *bucket_index_.key_at(bucket.slot_index()), bucket.total_count_, bucket.ready_count_);
}
std::uint64_t Http2ConnectionPoolCore::min_active_epoch() const noexcept {
    std::uint64_t min_epoch = std::numeric_limits<std::uint64_t>::max();
    for (const auto *bucket = active_bucket_head_; bucket; bucket = bucket->active_next_) {
        for (const auto *entry = bucket->all_.front(); entry; entry = bucket->all_.next_of(*entry))
            min_epoch = std::min(min_epoch, entry->epoch_);
        for (const auto *waiter = bucket->wait_head_; waiter; waiter = waiter->next_)
            min_epoch = std::min(min_epoch, waiter->epoch_);
    }
    return min_epoch;
}
bool Http2ConnectionPoolCore::is_drained_before(std::uint64_t target_epoch) const noexcept {
    return is_drained() || min_active_epoch() >= target_epoch;
}
void Http2ConnectionPoolCore::notify_drained() noexcept {
    if (!join_head_)
        return;
    const bool full_drained = is_drained();
    std::uint64_t min_live_epoch = 0;
    bool min_epoch_computed = false;
    auto **pos = &join_head_;
    while (*pos) {
        auto *waiter = *pos;
        bool ready = full_drained;
        if (!ready && waiter->target_epoch_ != 0) {
            if (!min_epoch_computed) {
                min_live_epoch = min_active_epoch();
                min_epoch_computed = true;
            }
            ready = min_live_epoch >= waiter->target_epoch_;
        }
        if (!ready) {
            pos = &waiter->next_;
            continue;
        }
        *pos = waiter->next_;
        waiter->next_ = nullptr;
        waiter->linked_ = false;
        waiter->posted_ = true;
        loop_->post_local<DrainWaiter, &DrainWaiter::notify_, &DrainWaiter::on_defer>(*waiter);
    }
}
void Http2ConnectionPoolCore::on_retry(Http2ConnectionPoolGroupBucket *bucket) noexcept {
    bucket->pool_->wake_waiters(*bucket);
}
void Http2ConnectionPoolCore::cancel_expiry() noexcept {
    if (expiry_timer_.is_in_heap())
        loop_->cancel<Http2ConnectionPoolCore, &Http2ConnectionPoolCore::expiry_timer_>(*this);
}
void Http2ConnectionPoolCore::arm_expiry() noexcept {
    if (expiry_timer_.is_in_heap() || global_idle_.empty() ||
        options_.idle_timeout == std::chrono::milliseconds::max()) {
        return;
    }
    const auto expiry_at = saturating_add(global_idle_.front()->idle_since_, options_.idle_timeout);
    if (expiry_at == Clock::time_point::max()) {
        return;
    }
    loop_->post_at<Http2ConnectionPoolCore, &Http2ConnectionPoolCore::expiry_timer_,
                   &Http2ConnectionPoolCore::on_expiry>(expiry_at, *this);
}
void Http2ConnectionPoolCore::on_expiry(Http2ConnectionPoolCore *pool) noexcept {
    const auto now = pool->loop_->now();
    while (auto *entry = pool->global_idle_.front()) {
        if (saturating_add(entry->idle_since_, pool->options_.idle_timeout) > now)
            break;
        pool->retire(*entry);
    }
    pool->arm_expiry();
}
void Http2ConnectionPoolCore::clear() noexcept {
    ++clear_epoch_;
    if (!conn_total_ && !acquire_count_)
        return;
    FIBER_ASSERT(loop_->in_loop());
    cancel_expiry();
    for (auto *bucket = active_bucket_head_; bucket;) {
        auto *next = bucket->active_next_;
        if (bucket->retry_timer_.is_in_heap())
            loop_->cancel<Http2ConnectionPoolGroupBucket, &Http2ConnectionPoolGroupBucket::retry_timer_>(*bucket);
        for (auto *waiter = bucket->wait_head_; waiter; waiter = waiter->next_)
            waiter->signal(IoErr::Canceled);
        for (auto *entry = bucket->all_.front(); entry; entry = bucket->all_.next_of(*entry))
            retire(*entry);
        bucket = next;
    }
}
void Http2ConnectionPoolCore::shutdown() noexcept {
    shutdown_ = true;
    clear();
}
async::Task<void> Http2ConnectionPoolCore::join() noexcept {
    FIBER_ASSERT(loop_->in_loop());
    co_await JoinAwaiter(*this);
}
} // namespace fiber::http
