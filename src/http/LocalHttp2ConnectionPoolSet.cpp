#include <fiber/http/LocalHttp2ConnectionPoolSet.h>

#include <atomic>
#include <coroutine>
#include <memory>
#include <new>
#include <utility>

#include <fiber/common/Assert.h>

namespace fiber::http {

struct LocalHttp2ConnectionPoolSet::ClearState : public common::NonCopyable, public common::NonMovable {
    enum class CallerState : std::uint8_t { Waiting, Notified, Resumed, Canceled };

    LocalHttp2ConnectionPoolSet *set = nullptr;
    event::EventLoop *caller_loop = nullptr;
    std::coroutine_handle<> handle{};
    std::atomic<CallerState> caller_state{CallerState::Waiting};
    std::atomic<std::size_t> remaining{0};
    std::atomic<std::size_t> ref_count{0};
    std::unique_ptr<ShardOp[]> ops{};
    event::EventLoop::NotifyEntry resume_notify{};

    void retain() noexcept { ref_count.fetch_add(1, std::memory_order_relaxed); }

    void release() noexcept {
        if (ref_count.fetch_sub(1, std::memory_order_acq_rel) == 1) {
            delete this;
        }
    }

    void cancel_caller() noexcept {
        CallerState state = caller_state.load(std::memory_order_acquire);
        while (state == CallerState::Waiting || state == CallerState::Notified) {
            if (caller_state.compare_exchange_weak(state, CallerState::Canceled, std::memory_order_acq_rel,
                                                   std::memory_order_acquire)) {
                handle = {};
                return;
            }
        }
    }

    static void on_shard_notify(ShardOp *op) noexcept {
        FIBER_ASSERT(op != nullptr);
        run_shard(*op);
    }

    static void on_shard_drained(Http2ConnectionPoolCore::DrainWaiter *waiter) noexcept {
        FIBER_ASSERT(waiter != nullptr);
        FIBER_ASSERT(waiter->ctx_ != nullptr);
        static_cast<ClearState *>(waiter->ctx_)->on_shard_done();
    }

    static void run_shard(ShardOp &op) noexcept {
        FIBER_ASSERT(op.owner != nullptr);
        FIBER_ASSERT(op.core != nullptr);
        op.core->clear();
        const std::uint64_t target_epoch = op.core->clear_epoch();
        if (op.core->is_drained_before(target_epoch)) {
            static_cast<ClearState *>(op.owner)->on_shard_done();
            return;
        }
        op.drain_waiter.cb_ = &ClearState::on_shard_drained;
        op.drain_waiter.ctx_ = op.owner;
        op.drain_waiter.target_epoch_ = target_epoch;
        op.core->add_drain_waiter(op.drain_waiter);
    }

    void on_shard_done() noexcept {
        if (remaining.fetch_sub(1, std::memory_order_acq_rel) != 1) {
            return;
        }

        CallerState expected = CallerState::Waiting;
        if (caller_state.compare_exchange_strong(expected, CallerState::Notified, std::memory_order_acq_rel,
                                                 std::memory_order_acquire)) {
            FIBER_ASSERT(caller_loop != nullptr);
            retain();
            caller_loop->post<ClearState, &ClearState::resume_notify, &ClearState::on_resume_notify>(*this);
        }

        LocalHttp2ConnectionPoolSet *pool_set = std::exchange(set, nullptr);
        FIBER_ASSERT(pool_set != nullptr);
        pool_set->on_admin_op_complete(false);
        release();
    }

    static void on_resume_notify(ClearState *state) noexcept {
        FIBER_ASSERT(state != nullptr);
        CallerState expected = CallerState::Notified;
        if (state->caller_state.compare_exchange_strong(expected, CallerState::Resumed, std::memory_order_acq_rel,
                                                        std::memory_order_acquire)) {
            auto resume_handle = std::exchange(state->handle, {});
            if (resume_handle) {
                resume_handle.resume();
            }
        }
        state->release();
    }
};

class LocalHttp2ConnectionPoolSet::AdminAwaiter : public common::NonCopyable, public common::NonMovable {
public:
    explicit AdminAwaiter(LocalHttp2ConnectionPoolSet &set) noexcept : set_(&set), owns_clear_token_(true) {}

    ~AdminAwaiter() {
        if (ClearState *state = std::exchange(state_, nullptr)) {
            state->cancel_caller();
            state->release();
        } else if (owns_clear_token_) {
            owns_clear_token_ = false;
            set_->on_admin_op_complete(false);
        }
    }

    bool await_ready() noexcept {
        const std::size_t shard_count = set_->size();
        if (!set_->storage_ || shard_count == 0) {
            complete_sync_token();
            return true;
        }
        if (set_->group().running()) {
            return false;
        }
        for (std::size_t i = 0; i < shard_count; ++i) {
            Http2ConnectionPoolCore &core = set_->core_at(i);
            FIBER_ASSERT(core.connection_total() == 0 && core.group_count() == 0);
            core.clear();
        }
        complete_sync_token();
        return true;
    }

    bool await_suspend(std::coroutine_handle<> handle) noexcept {
        FIBER_ASSERT(set_ != nullptr);
        FIBER_ASSERT(owns_clear_token_);
        auto *caller_loop = event::EventLoop::current_or_null();
        FIBER_ASSERT(caller_loop != nullptr);

        const std::size_t shard_count = set_->size();
        FIBER_ASSERT(shard_count != 0);

        std::unique_ptr<ClearState> state(new (std::nothrow) ClearState());
        std::unique_ptr<ShardOp[]> ops(new (std::nothrow) ShardOp[shard_count]);
        if (!state || !ops) {
            complete_sync_token();
            return false;
        }

        state->set = set_;
        state->caller_loop = caller_loop;
        state->handle = handle;
        state->ops = std::move(ops);
        state->remaining.store(shard_count, std::memory_order_release);
        // One reference for this awaiter, one shared reference for all shard ops.
        state->ref_count.store(2, std::memory_order_relaxed);

        ClearState *raw_state = state.release();
        owns_clear_token_ = false;
        state_ = raw_state;

        std::size_t local_index = shard_count;
        if (caller_loop->group() == &set_->group() && caller_loop->has_group_index()) {
            local_index = caller_loop->group_index();
        }

        for (std::size_t i = 0; i < shard_count; ++i) {
            if (i == local_index) {
                continue;
            }
            ShardOp &op = raw_state->ops[i];
            op.owner = raw_state;
            op.core = &set_->core_at(i);
            op.core->loop().post<ShardOp, &ShardOp::notify, &ClearState::on_shard_notify>(op);
        }

        if (local_index < shard_count) {
            ShardOp &op = raw_state->ops[local_index];
            op.owner = raw_state;
            op.core = &set_->core_at(local_index);
            ClearState::run_shard(op);
        }
        return true;
    }

    void await_resume() noexcept {
        if (ClearState *state = std::exchange(state_, nullptr)) {
            state->release();
        }
    }

private:
    void complete_sync_token() noexcept {
        if (owns_clear_token_) {
            owns_clear_token_ = false;
            set_->on_admin_op_complete(false);
        }
    }

    LocalHttp2ConnectionPoolSet *set_ = nullptr;
    ClearState *state_ = nullptr;
    bool owns_clear_token_ = false;
};

LocalHttp2ConnectionPoolSet::LocalHttp2ConnectionPoolSet(event::EventLoopGroup &group, Options pool_options) noexcept :
    group_(&group), pool_options_(pool_options),
    storage_(group.size() != 0 ? new (std::nothrow) Slot[group.size()] : nullptr) {
    if (!storage_) {
        return;
    }
    for (std::size_t i = 0; i < group.size(); ++i) {
        auto *core = reinterpret_cast<Http2ConnectionPoolCore *>(storage_[i].storage);
        std::construct_at(core, group.at(i), pool_options_);
        core->set_external_shutdown_flag(&shutdown_requested_);
    }
}

LocalHttp2ConnectionPoolSet::LocalHttp2ConnectionPoolSet(event::EventLoopGroup &group) noexcept :
    LocalHttp2ConnectionPoolSet(group, Options{}) {}

LocalHttp2ConnectionPoolSet::~LocalHttp2ConnectionPoolSet() {
    FIBER_ASSERT(active_clear_ops_ == 0);
    if (!storage_) {
        return;
    }
    for (std::size_t i = 0; i < group_->size(); ++i) {
        auto *core = reinterpret_cast<Http2ConnectionPoolCore *>(storage_[i].storage);
        std::destroy_at(core);
    }
}

bool LocalHttp2ConnectionPoolSet::init() noexcept {
    if (group_->size() != 0 && !storage_) {
        return false;
    }
    for (std::size_t i = 0; i < group_->size(); ++i) {
        if (!core_at(i).init()) {
            return false;
        }
    }
    return true;
}

async::Task<void> LocalHttp2ConnectionPoolSet::clear_async() noexcept {
    {
        std::scoped_lock guard(shutdown_mu_);
        if (shutdown_requested_.load(std::memory_order_relaxed)) {
            co_return;
        }
        ++active_clear_ops_;
    }
    co_await AdminAwaiter(*this);
}

async::Task<void> LocalHttp2ConnectionPoolSet::shutdown_async() noexcept {
    bool leader = false;
    {
        std::scoped_lock guard(shutdown_mu_);
        if (!shutdown_requested_.load(std::memory_order_relaxed)) {
            shutdown_wg_.add();
            shutdown_requested_.store(true, std::memory_order_release);
            leader = true;
        }
    }

    if (leader) {
        start_shutdown_shards();
    }

    co_await shutdown_wg_.join();
}

void LocalHttp2ConnectionPoolSet::start_shutdown_shards() noexcept {
    const std::size_t shard_count = size();
    if (!storage_ || shard_count == 0) {
        on_admin_op_complete(true);
        return;
    }
    if (!group_->running()) {
        for (std::size_t i = 0; i < shard_count; ++i) {
            Http2ConnectionPoolCore &core = core_at(i);
            FIBER_ASSERT(core.connection_total() == 0 && core.group_count() == 0);
            core.shutdown();
        }
        on_admin_op_complete(true);
        return;
    }

    shutdown_remaining_.store(shard_count, std::memory_order_release);
    auto *current = event::EventLoop::current_or_null();
    std::size_t local_index = shard_count;
    if (current && current->group() == group_ && current->has_group_index()) {
        local_index = current->group_index();
    }

    for (std::size_t i = 0; i < shard_count; ++i) {
        if (i == local_index) {
            continue;
        }
        ShardOp &op = storage_[i].shutdown_op;
        op.owner = this;
        op.core = &core_at(i);
        op.core->loop().post<ShardOp, &ShardOp::notify, &LocalHttp2ConnectionPoolSet::on_shutdown_shard_notify>(op);
    }

    if (local_index < shard_count) {
        ShardOp &op = storage_[local_index].shutdown_op;
        op.owner = this;
        op.core = &core_at(local_index);
        run_shutdown_shard(op);
    }
}

void LocalHttp2ConnectionPoolSet::on_shutdown_shard_notify(ShardOp *op) noexcept {
    FIBER_ASSERT(op != nullptr);
    run_shutdown_shard(*op);
}

void LocalHttp2ConnectionPoolSet::on_shutdown_shard_drained(Http2ConnectionPoolCore::DrainWaiter *waiter) noexcept {
    FIBER_ASSERT(waiter != nullptr);
    FIBER_ASSERT(waiter->ctx_ != nullptr);
    static_cast<LocalHttp2ConnectionPoolSet *>(waiter->ctx_)->on_shutdown_shard_done();
}

void LocalHttp2ConnectionPoolSet::run_shutdown_shard(ShardOp &op) noexcept {
    FIBER_ASSERT(op.owner != nullptr);
    FIBER_ASSERT(op.core != nullptr);
    op.core->shutdown();
    if (op.core->is_drained()) {
        static_cast<LocalHttp2ConnectionPoolSet *>(op.owner)->on_shutdown_shard_done();
        return;
    }
    op.drain_waiter.cb_ = &LocalHttp2ConnectionPoolSet::on_shutdown_shard_drained;
    op.drain_waiter.ctx_ = op.owner;
    op.drain_waiter.target_epoch_ = 0;
    op.core->add_drain_waiter(op.drain_waiter);
}

void LocalHttp2ConnectionPoolSet::on_shutdown_shard_done() noexcept {
    if (shutdown_remaining_.fetch_sub(1, std::memory_order_acq_rel) == 1) {
        on_admin_op_complete(true);
    }
}

void LocalHttp2ConnectionPoolSet::on_admin_op_complete(bool is_shutdown) noexcept {
    bool signal_shutdown_done = false;
    {
        std::scoped_lock guard(shutdown_mu_);
        if (is_shutdown) {
            FIBER_ASSERT(!shutdown_op_done_);
            shutdown_op_done_ = true;
            signal_shutdown_done = (active_clear_ops_ == 0);
        } else {
            FIBER_ASSERT(active_clear_ops_ > 0);
            --active_clear_ops_;
            signal_shutdown_done = (shutdown_op_done_ && active_clear_ops_ == 0);
        }
    }
    if (signal_shutdown_done) {
        shutdown_wg_.done();
    }
}

Http2ConnectionPoolCore &LocalHttp2ConnectionPoolSet::core_for(const event::EventLoop &loop) noexcept {
    FIBER_ASSERT(loop.group() == group_);
    FIBER_ASSERT(loop.has_group_index());
    const std::size_t index = loop.group_index();
    FIBER_ASSERT(index < group_->size());
    FIBER_ASSERT(&group_->at(index) == &loop);
    return core_at(index);
}

const Http2ConnectionPoolCore &LocalHttp2ConnectionPoolSet::core_for(const event::EventLoop &loop) const noexcept {
    FIBER_ASSERT(loop.group() == group_);
    FIBER_ASSERT(loop.has_group_index());
    const std::size_t index = loop.group_index();
    FIBER_ASSERT(index < group_->size());
    FIBER_ASSERT(&group_->at(index) == &loop);
    return core_at(index);
}

} // namespace fiber::http
