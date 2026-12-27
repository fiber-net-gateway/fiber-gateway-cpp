#include <fiber/common/Assert.h>
#include <fiber/quic/QuicQlogFileSink.h>

#include <cerrno>
#include <charconv>
#include <climits>
#include <cstring>
#include <fcntl.h>
#include <new>
#include <unistd.h>
#include <utility>

namespace fiber::quic {

namespace {

constexpr char kHexDigits[] = "0123456789abcdef";
constexpr int kMaxWritevBatch = 16;

std::atomic<std::uint64_t> g_next_factory_instance_id{1};

struct ThreadLocalSampleState {
    std::uint64_t factory_id = 0;
    std::uint64_t counter = 0;
};

thread_local ThreadLocalSampleState g_qlog_sample_state{};

[[nodiscard]] bool append_slice(char *dst, std::size_t cap, std::size_t &pos, std::string_view text) noexcept {
    if (text.size() >= cap - pos) {
        return false;
    }
    std::memcpy(dst + pos, text.data(), text.size());
    pos += text.size();
    dst[pos] = '\0';
    return true;
}

[[nodiscard]] bool build_trace_file_path(const std::string &directory, QuicConnectionRole role,
                                         const QuicConnectionId &odcid, std::uint64_t trace_seq, char *out,
                                         std::size_t out_cap, std::size_t &out_len) noexcept {
    if (directory.empty() || out == nullptr || out_cap == 0) {
        return false;
    }
    std::size_t pos = 0;
    if (!append_slice(out, out_cap, pos, directory)) {
        return false;
    }
    if (pos > 0 && out[pos - 1] != '/') {
        if (!append_slice(out, out_cap, pos, "/")) {
            return false;
        }
    }
    if (!odcid.empty()) {
        char hex[kMaxConnectionIdLength * 2];
        const std::uint8_t *bytes = odcid.data();
        for (std::size_t i = 0; i < odcid.size(); ++i) {
            hex[i * 2] = kHexDigits[(bytes[i] >> 4U) & 0x0fU];
            hex[(i * 2) + 1] = kHexDigits[bytes[i] & 0x0fU];
        }
        if (!append_slice(out, out_cap, pos, std::string_view(hex, odcid.size() * 2))) {
            return false;
        }
    } else {
        if (!append_slice(out, out_cap, pos, "00")) {
            return false;
        }
    }

    char seq_buf[32];
    auto [ptr, ec] = std::to_chars(seq_buf, seq_buf + sizeof(seq_buf), trace_seq);
    if (ec != std::errc()) {
        return false;
    }
    if (!append_slice(out, out_cap, pos, "_") ||
        !append_slice(out, out_cap, pos, std::string_view(seq_buf, static_cast<std::size_t>(ptr - seq_buf)))) {
        return false;
    }

    const std::string_view suffix = role == QuicConnectionRole::Client ? "_client.sqlog" : "_server.sqlog";
    if (!append_slice(out, out_cap, pos, suffix)) {
        return false;
    }
    out_len = pos;
    return true;
}

[[nodiscard]] QuicQlogAsyncWriter::Chunk *chunk_from_op(QuicQlogAsyncWriter::OpNode *op) noexcept {
    return reinterpret_cast<QuicQlogAsyncWriter::Chunk *>(op);
}

[[nodiscard]] int resolve_write_fd(const QuicQlogAsyncWriter::OpNode *op) noexcept {
    if (op->stream != nullptr) {
        return op->stream->fd;
    }
    return op->fd;
}

} // namespace

QuicQlogFileSink::QuicQlogFileSink(int fd, std::size_t max_bytes, std::atomic<std::size_t> *active_counter) noexcept :
    fd_(fd), max_bytes_(max_bytes), active_counter_(active_counter) {}

QuicQlogFileSink::~QuicQlogFileSink() { close(); }

QuicQlogSink QuicQlogFileSink::as_sink() noexcept {
    static const QuicQlogSinkOps kOps{
            .write_record = &QuicQlogFileSink::write_record_thunk,
            .flush = &QuicQlogFileSink::flush_thunk,
            .destroy = &QuicQlogFileSink::destroy_thunk,
            .close_and_destroy = &QuicQlogFileSink::destroy_thunk,
    };
    return QuicQlogSink{
            .ctx = this,
            .ops = &kOps,
    };
}

bool QuicQlogFileSink::write_record(const char *data, std::size_t len) noexcept {
    if (fd_ < 0 || failed_ || limit_reached_ || (data == nullptr && len != 0)) {
        ++dropped_records_;
        return false;
    }
    if (len == 0) {
        return true;
    }
    if (max_bytes_ != 0 && (len > max_bytes_ || total_written_ > max_bytes_ - len)) {
        limit_reached_ = true;
        ++dropped_records_;
        return false;
    }

    if (buf_used_ + len > buf_.size()) {
        flush();
        if (failed_) {
            ++dropped_records_;
            return false;
        }
    }

    if (len > buf_.size()) {
        if (!write_all_fd(data, len)) {
            ++dropped_records_;
            return false;
        }
        total_written_ += len;
        return true;
    }

    std::memcpy(buf_.data() + buf_used_, data, len);
    buf_used_ += len;
    total_written_ += len;
    return true;
}

void QuicQlogFileSink::flush() noexcept {
    if (fd_ < 0 || failed_ || buf_used_ == 0) {
        return;
    }
    if (write_all_fd(buf_.data(), buf_used_)) {
        buf_used_ = 0;
    }
}

void QuicQlogFileSink::close() noexcept {
    if (fd_ >= 0) {
        flush();
        ::close(fd_);
        fd_ = -1;
    }
    if (active_counter_ != nullptr) {
        active_counter_->fetch_sub(1, std::memory_order_release);
        active_counter_ = nullptr;
    }
}

bool QuicQlogFileSink::write_all_fd(const char *data, std::size_t len) noexcept {
    std::size_t written = 0;
    while (written < len) {
        const ssize_t rc = ::write(fd_, data + written, len - written);
        if (rc > 0) {
            written += static_cast<std::size_t>(rc);
            continue;
        }
        if (rc < 0 && errno == EINTR) {
            continue;
        }
        failed_ = true;
        return false;
    }
    return true;
}

bool QuicQlogFileSink::write_record_thunk(void *ctx, const char *data, std::size_t len) noexcept {
    return static_cast<QuicQlogFileSink *>(ctx)->write_record(data, len);
}

void QuicQlogFileSink::flush_thunk(void *ctx) noexcept { static_cast<QuicQlogFileSink *>(ctx)->flush(); }

void QuicQlogFileSink::destroy_thunk(void *ctx) noexcept { delete static_cast<QuicQlogFileSink *>(ctx); }

QuicQlogAsyncWriter::QuicQlogAsyncWriter() noexcept : QuicQlogAsyncWriter(Options{}) {}

QuicQlogAsyncWriter::QuicQlogAsyncWriter(Options options) noexcept :
    max_queued_chunks_(options.max_queued_chunks),
    max_staging_chunks_(options.max_staging_chunks != 0 ? options.max_staging_chunks : options.max_queued_chunks),
    max_cached_chunks_(options.max_cached_chunks) {}

QuicQlogAsyncWriter::~QuicQlogAsyncWriter() { stop(); }

std::size_t QuicQlogAsyncWriter::staged_chunks() const noexcept {
    std::scoped_lock<std::mutex> lock(mu_);
    return staged_chunks_;
}

std::size_t QuicQlogAsyncWriter::queued_chunks() const noexcept {
    std::scoped_lock<std::mutex> lock(mu_);
    return queued_chunks_;
}

std::size_t QuicQlogAsyncWriter::cached_chunks() const noexcept {
    std::scoped_lock<std::mutex> lock(mu_);
    return free_chunk_count_;
}

bool QuicQlogAsyncWriter::start() noexcept {
    std::scoped_lock<std::mutex> lock(mu_);
    if (worker_started_) {
        return true;
    }
    stopping_ = false;
    worker_exited_ = false;
    const int rc = ::pthread_create(&worker_, nullptr, &QuicQlogAsyncWriter::worker_entry, this);
    if (rc != 0) {
        worker_exited_ = true;
        return false;
    }
    worker_started_ = true;
    return true;
}

void *QuicQlogAsyncWriter::worker_entry(void *ctx) noexcept {
    static_cast<QuicQlogAsyncWriter *>(ctx)->writer_loop();
    return nullptr;
}

void QuicQlogAsyncWriter::enqueue_op_locked(OpNode *op, bool &notify) noexcept {
    op->next = nullptr;
    notify = (pending_head_ == nullptr);
    if (pending_tail_ != nullptr) {
        pending_tail_->next = op;
    } else {
        pending_head_ = op;
    }
    pending_tail_ = op;
}

QuicQlogAsyncWriter::OpNode *QuicQlogAsyncWriter::acquire_op_locked() noexcept {
    if (free_op_head_ != nullptr) {
        OpNode *op = free_op_head_;
        free_op_head_ = op->next;
        --free_op_count_;
        *op = OpNode{};
        return op;
    }
    return nullptr;
}

QuicQlogAsyncWriter::Chunk *QuicQlogAsyncWriter::pop_cached_chunk_locked() noexcept {
    if (free_head_ == nullptr) {
        return nullptr;
    }
    Chunk *chunk = free_head_;
    free_head_ = chunk_from_op(chunk->op.next);
    --free_chunk_count_;
    chunk->op = OpNode{};
    chunk->op.kind = OpKind::WriteChunk;
    chunk->len = 0;
    chunk->close_after_write = false;
    return chunk;
}

bool QuicQlogAsyncWriter::try_cache_chunk_locked(Chunk *chunk) noexcept {
    if (stopping_ || worker_exited_ || free_chunk_count_ >= max_cached_chunks_) {
        return false;
    }
    chunk->op = OpNode{};
    chunk->op.kind = OpKind::WriteChunk;
    chunk->len = 0;
    chunk->close_after_write = false;
    chunk->op.next = free_head_ != nullptr ? &free_head_->op : nullptr;
    free_head_ = chunk;
    ++free_chunk_count_;
    return true;
}

QuicQlogAsyncWriter::Stream *QuicQlogAsyncWriter::submit_open(const char *path, std::size_t path_len) noexcept {
    if (path == nullptr || path_len == 0) {
        return nullptr;
    }

    auto *stream = new (std::nothrow) Stream{};
    if (stream == nullptr) {
        return nullptr;
    }
    auto *path_copy = new (std::nothrow) char[path_len + 1];
    if (path_copy == nullptr) {
        delete stream;
        return nullptr;
    }
    std::memcpy(path_copy, path, path_len);
    path_copy[path_len] = '\0';

    OpNode *op = nullptr;
    bool notify = false;
    bool rejected = false;
    {
        std::scoped_lock<std::mutex> lock(mu_);
        if (stopping_ || worker_exited_) {
            rejected = true;
        } else {
            op = acquire_op_locked();
            if (op != nullptr) {
                op->kind = OpKind::OpenStream;
                op->stream = stream;
                op->arg.open_path = path_copy;
                enqueue_op_locked(op, notify);
            }
        }
    }
    if (rejected) {
        delete[] path_copy;
        delete stream;
        return nullptr;
    }
    if (op == nullptr) {
        op = new (std::nothrow) OpNode{};
        if (op == nullptr) {
            delete[] path_copy;
            delete stream;
            return nullptr;
        }
        op->kind = OpKind::OpenStream;
        op->stream = stream;
        op->arg.open_path = path_copy;

        std::scoped_lock<std::mutex> lock(mu_);
        if (stopping_ || worker_exited_) {
            delete op;
            delete[] path_copy;
            delete stream;
            return nullptr;
        }
        enqueue_op_locked(op, notify);
    }
    if (notify) {
        cv_.notify_one();
    }
    return stream;
}

QuicQlogAsyncWriter::Chunk *QuicQlogAsyncWriter::acquire_chunk() noexcept {
    {
        std::scoped_lock<std::mutex> lock(mu_);
        if (stopping_ || worker_exited_ || max_queued_chunks_ == 0 || staged_chunks_ >= max_staging_chunks_) {
            dropped_chunks_.fetch_add(1, std::memory_order_relaxed);
            return nullptr;
        }
        ++staged_chunks_;
        if (Chunk *chunk = pop_cached_chunk_locked(); chunk != nullptr) {
            return chunk;
        }
    }

    auto *chunk = new (std::nothrow) Chunk;
    if (chunk == nullptr) {
        std::scoped_lock<std::mutex> lock(mu_);
        if (staged_chunks_ > 0) {
            --staged_chunks_;
        }
        dropped_chunks_.fetch_add(1, std::memory_order_relaxed);
        return nullptr;
    }
    chunk->op = OpNode{};
    chunk->op.kind = OpKind::WriteChunk;
    chunk->len = 0;
    chunk->close_after_write = false;
    return chunk;
}

void QuicQlogAsyncWriter::submit_chunk(int fd, Chunk *chunk) noexcept { submit_chunk_impl(nullptr, fd, chunk); }

void QuicQlogAsyncWriter::submit_chunk(Stream *stream, Chunk *chunk) noexcept { submit_chunk_impl(stream, -1, chunk); }

void QuicQlogAsyncWriter::submit_chunk_impl(Stream *stream, int fd, Chunk *chunk) noexcept {
    if (chunk == nullptr) {
        return;
    }
    bool notify = false;
    bool destroy_chunk = false;
    {
        std::scoped_lock<std::mutex> lock(mu_);
        if (staged_chunks_ > 0) {
            --staged_chunks_;
        }
        if (stopping_ || worker_exited_ || (stream == nullptr && fd < 0) || chunk->len == 0) {
            destroy_chunk = !try_cache_chunk_locked(chunk);
        } else if (queued_chunks_ >= max_queued_chunks_) {
            dropped_chunks_.fetch_add(1, std::memory_order_relaxed);
            destroy_chunk = !try_cache_chunk_locked(chunk);
        } else {
            chunk->op.kind = OpKind::WriteChunk;
            chunk->op.stream = stream;
            chunk->op.fd = fd;
            chunk->op.arg.active_counter = nullptr;
            chunk->close_after_write = false;
            ++queued_chunks_;
            enqueue_op_locked(&chunk->op, notify);
        }
    }
    if (destroy_chunk) {
        delete chunk;
        return;
    }
    if (notify) {
        cv_.notify_one();
    }
}

QuicQlogAsyncWriter::Chunk *QuicQlogAsyncWriter::submit_and_acquire_chunk(Stream *stream, int fd,
                                                                          Chunk *chunk) noexcept {
    if (chunk == nullptr) {
        return acquire_chunk();
    }

    bool notify = false;
    bool destroy_submitted = false;
    bool need_alloc = false;
    Chunk *replacement = nullptr;
    {
        std::scoped_lock<std::mutex> lock(mu_);
        if (staged_chunks_ > 0) {
            --staged_chunks_;
        }
        bool queue_backpressured = false;
        if (stopping_ || worker_exited_ || (stream == nullptr && fd < 0) || chunk->len == 0) {
            destroy_submitted = !try_cache_chunk_locked(chunk);
        } else if (queued_chunks_ >= max_queued_chunks_) {
            dropped_chunks_.fetch_add(1, std::memory_order_relaxed);
            destroy_submitted = !try_cache_chunk_locked(chunk);
            queue_backpressured = true;
        } else {
            chunk->op.kind = OpKind::WriteChunk;
            chunk->op.stream = stream;
            chunk->op.fd = fd;
            chunk->op.arg.active_counter = nullptr;
            chunk->close_after_write = false;
            ++queued_chunks_;
            enqueue_op_locked(&chunk->op, notify);
        }

        if (!queue_backpressured) {
            if (!stopping_ && !worker_exited_ && max_queued_chunks_ > 0 && staged_chunks_ < max_staging_chunks_) {
                ++staged_chunks_;
                replacement = pop_cached_chunk_locked();
                if (replacement == nullptr) {
                    need_alloc = true;
                }
            } else {
                dropped_chunks_.fetch_add(1, std::memory_order_relaxed);
            }
        }
    }

    if (destroy_submitted) {
        delete chunk;
    }
    if (notify) {
        cv_.notify_one();
    }
    if (!need_alloc) {
        return replacement;
    }

    replacement = new (std::nothrow) Chunk;
    if (replacement == nullptr) {
        std::scoped_lock<std::mutex> lock(mu_);
        if (staged_chunks_ > 0) {
            --staged_chunks_;
        }
        dropped_chunks_.fetch_add(1, std::memory_order_relaxed);
        return nullptr;
    }
    replacement->op = OpNode{};
    replacement->op.kind = OpKind::WriteChunk;
    replacement->len = 0;
    replacement->close_after_write = false;
    return replacement;
}

void QuicQlogAsyncWriter::submit_close(int fd, Chunk *chunk, std::atomic<std::size_t> *active_counter) noexcept {
    submit_close_impl(nullptr, fd, chunk, active_counter);
}

void QuicQlogAsyncWriter::submit_close(Stream *stream, Chunk *chunk,
                                       std::atomic<std::size_t> *active_counter) noexcept {
    submit_close_impl(stream, -1, chunk, active_counter);
}

void QuicQlogAsyncWriter::submit_close_impl(Stream *stream, int fd, Chunk *chunk,
                                            std::atomic<std::size_t> *active_counter) noexcept {
    if (stream == nullptr && fd < 0 && chunk == nullptr) {
        if (active_counter != nullptr) {
            active_counter->fetch_sub(1, std::memory_order_release);
        }
        return;
    }

    // Fused path: chunk has pending bytes -> carry the close flag directly on
    // the chunk so zero extra OpNode allocation is needed (unless the queued
    // I/O backlog is saturated, in which case we drop the trailing chunk and
    // fall through to a 32 B CloseStream/CloseFd OpNode).
    if (chunk != nullptr && chunk->len > 0) {
        bool notify = false;
        bool run_inline = false;
        bool destroy_dropped_chunk = false;
        bool dropped_for_close_node = false;
        {
            std::scoped_lock<std::mutex> lock(mu_);
            if (staged_chunks_ > 0) {
                --staged_chunks_;
            }
            if (worker_exited_) {
                run_inline = true;
            } else if (queued_chunks_ < max_queued_chunks_) {
                chunk->op.kind = OpKind::WriteChunk;
                chunk->op.stream = stream;
                chunk->op.fd = fd;
                chunk->op.arg.active_counter = active_counter;
                chunk->close_after_write = true;
                ++queued_chunks_;
                enqueue_op_locked(&chunk->op, notify);
            } else {
                dropped_chunks_.fetch_add(1, std::memory_order_relaxed);
                destroy_dropped_chunk = !try_cache_chunk_locked(chunk);
                dropped_for_close_node = true;
            }
        }
        if (run_inline) {
            const int target_fd = stream != nullptr ? stream->fd : fd;
            if (target_fd >= 0) {
                write_all_fd(target_fd, chunk->data.data(), chunk->len);
                ::close(target_fd);
                if (stream != nullptr) {
                    stream->fd = -1;
                }
            }
            delete stream;
            if (active_counter != nullptr) {
                active_counter->fetch_sub(1, std::memory_order_release);
            }
            delete chunk;
            return;
        }
        if (destroy_dropped_chunk) {
            delete chunk;
        }
        if (!dropped_for_close_node) {
            if (notify) {
                cv_.notify_one();
            }
            return;
        }
        chunk = nullptr;
    }

    // No buffered bytes to write: recycle any empty chunk and enqueue a 32 B
    // CloseStream / CloseFd OpNode instead of allocating a 16 KiB Chunk.
    bool notify = false;
    bool run_inline = false;
    bool destroy_empty_chunk = false;
    OpNode *op = nullptr;
    {
        std::scoped_lock<std::mutex> lock(mu_);
        if (chunk != nullptr) {
            if (staged_chunks_ > 0) {
                --staged_chunks_;
            }
            destroy_empty_chunk = !try_cache_chunk_locked(chunk);
        }

        if (worker_exited_) {
            run_inline = true;
        } else {
            op = acquire_op_locked();
            if (op != nullptr) {
                op->kind = stream != nullptr ? OpKind::CloseStream : OpKind::CloseFd;
                op->stream = stream;
                op->fd = fd;
                op->arg.active_counter = active_counter;
                enqueue_op_locked(op, notify);
            }
        }
    }
    if (destroy_empty_chunk) {
        delete chunk;
    }
    if (run_inline) {
        const int target_fd = stream != nullptr ? stream->fd : fd;
        if (target_fd >= 0) {
            ::close(target_fd);
            if (stream != nullptr) {
                stream->fd = -1;
            }
        }
        delete stream;
        if (active_counter != nullptr) {
            active_counter->fetch_sub(1, std::memory_order_release);
        }
        return;
    }
    if (op != nullptr) {
        if (notify) {
            cv_.notify_one();
        }
        return;
    }

    op = new (std::nothrow) OpNode{};
    if (op == nullptr) {
        drain();
        const int target_fd = stream != nullptr ? stream->fd : fd;
        if (target_fd >= 0) {
            ::close(target_fd);
            if (stream != nullptr) {
                stream->fd = -1;
            }
        }
        delete stream;
        if (active_counter != nullptr) {
            active_counter->fetch_sub(1, std::memory_order_release);
        }
        return;
    }
    op->kind = stream != nullptr ? OpKind::CloseStream : OpKind::CloseFd;
    op->stream = stream;
    op->fd = fd;
    op->arg.active_counter = active_counter;
    {
        std::scoped_lock<std::mutex> lock(mu_);
        if (worker_exited_) {
            run_inline = true;
        } else {
            enqueue_op_locked(op, notify);
        }
    }
    if (run_inline) {
        delete op;
        const int target_fd = stream != nullptr ? stream->fd : fd;
        if (target_fd >= 0) {
            ::close(target_fd);
            if (stream != nullptr) {
                stream->fd = -1;
            }
        }
        delete stream;
        if (active_counter != nullptr) {
            active_counter->fetch_sub(1, std::memory_order_release);
        }
        return;
    }
    if (notify) {
        cv_.notify_one();
    }
}

void QuicQlogAsyncWriter::drain() noexcept {
    std::unique_lock<std::mutex> lock(mu_);
    drain_cv_.wait(lock, [this]() noexcept { return pending_head_ == nullptr && !writing_batch_; });
}

void QuicQlogAsyncWriter::stop() noexcept {
    bool should_join = false;
    pthread_t handle{};
    {
        std::scoped_lock<std::mutex> lock(mu_);
        stopping_ = true;
        if (worker_started_) {
            should_join = true;
            handle = worker_;
            worker_started_ = false;
        }
    }
    cv_.notify_all();
    if (should_join) {
        (void) ::pthread_join(handle, nullptr);
    }
    std::scoped_lock<std::mutex> lock(mu_);
    worker_exited_ = true;
    while (free_head_ != nullptr) {
        Chunk *chunk = free_head_;
        free_head_ = chunk_from_op(chunk->op.next);
        delete chunk;
    }
    free_chunk_count_ = 0;
    staged_chunks_ = 0;
    queued_chunks_ = 0;
    while (free_op_head_ != nullptr) {
        OpNode *op = free_op_head_;
        free_op_head_ = op->next;
        delete op;
    }
    free_op_count_ = 0;
}

void QuicQlogAsyncWriter::writer_loop() noexcept {
    std::unique_lock<std::mutex> lock(mu_);
    for (;;) {
        cv_.wait(lock, [this]() noexcept { return pending_head_ != nullptr || stopping_; });
        if (pending_head_ == nullptr) {
            if (stopping_) {
                worker_exited_ = true;
                break;
            }
            continue;
        }

        OpNode *batch = pending_head_;
        pending_head_ = nullptr;
        pending_tail_ = nullptr;
        writing_batch_ = true;
        lock.unlock();

        Chunk *recycled_chunks_head = nullptr;
        Chunk *recycled_chunks_tail = nullptr;
        std::size_t recycled_chunks_count = 0;
        std::size_t finished_queued_chunks = 0;
        OpNode *recycled_ops_head = nullptr;
        OpNode *recycled_ops_tail = nullptr;
        std::size_t recycled_ops_count = 0;

        auto recycle_chunk = [&](Chunk *chunk) noexcept {
            chunk->op = OpNode{};
            chunk->op.kind = OpKind::WriteChunk;
            chunk->len = 0;
            chunk->close_after_write = false;
            if (recycled_chunks_tail != nullptr) {
                recycled_chunks_tail->op.next = &chunk->op;
            } else {
                recycled_chunks_head = chunk;
            }
            recycled_chunks_tail = chunk;
            ++recycled_chunks_count;
        };

        auto recycle_op = [&](OpNode *op) noexcept {
            if (recycled_ops_count >= kMaxCachedOpNodes) {
                delete op;
                return;
            }
            op->next = nullptr;
            if (recycled_ops_tail != nullptr) {
                recycled_ops_tail->next = op;
            } else {
                recycled_ops_head = op;
            }
            recycled_ops_tail = op;
            ++recycled_ops_count;
        };

        while (batch != nullptr) {
            OpNode *op = batch;
            batch = op->next;
            op->next = nullptr;

            switch (op->kind) {
                case OpKind::OpenStream: {
                    Stream *stream = op->stream;
                    char *path = op->arg.open_path;
                    if (stream != nullptr && path != nullptr) {
                        const int opened_fd = ::open(path, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0644);
                        if (opened_fd >= 0) {
                            stream->fd = opened_fd;
                        } else {
                            stream->failed = true;
                            write_errors_.fetch_add(1, std::memory_order_relaxed);
                        }
                    }
                    delete[] path;
                    recycle_op(op);
                    break;
                }

                case OpKind::WriteChunk: {
                    Chunk *first = chunk_from_op(op);
                    Stream *target_stream = op->stream;
                    const int target_fd = resolve_write_fd(op);

                    Chunk *run[kMaxWritevBatch];
                    iovec iovs[kMaxWritevBatch];
                    int run_count = 0;
                    int iov_count = 0;
                    run[run_count++] = first;
                    if (target_fd >= 0 && first->len > 0) {
                        iovs[iov_count].iov_base = first->data.data();
                        iovs[iov_count].iov_len = first->len;
                        ++iov_count;
                    }

                    Chunk *closing_chunk = first->close_after_write ? first : nullptr;
                    while (closing_chunk == nullptr && run_count < kMaxWritevBatch && batch != nullptr &&
                           batch->kind == OpKind::WriteChunk) {
                        const bool same_target = target_stream != nullptr
                                                         ? (batch->stream == target_stream)
                                                         : (batch->stream == nullptr && batch->fd == target_fd);
                        if (!same_target) {
                            break;
                        }
                        OpNode *next_op = batch;
                        batch = next_op->next;
                        next_op->next = nullptr;
                        Chunk *next_chunk = chunk_from_op(next_op);
                        run[run_count++] = next_chunk;
                        if (target_fd >= 0 && next_chunk->len > 0) {
                            iovs[iov_count].iov_base = next_chunk->data.data();
                            iovs[iov_count].iov_len = next_chunk->len;
                            ++iov_count;
                        }
                        if (next_chunk->close_after_write) {
                            closing_chunk = next_chunk;
                            break;
                        }
                    }

                    if (target_fd >= 0 && iov_count > 0) {
                        if (iov_count == 1) {
                            write_all_fd(target_fd, static_cast<const char *>(iovs[0].iov_base), iovs[0].iov_len);
                        } else {
                            writev_all_fd(target_fd, iovs, iov_count);
                        }
                        written_chunks_.fetch_add(static_cast<std::uint64_t>(iov_count), std::memory_order_relaxed);
                    }

                    if (closing_chunk != nullptr) {
                        if (target_fd >= 0) {
                            ::close(target_fd);
                            if (target_stream != nullptr) {
                                target_stream->fd = -1;
                            }
                        }
                        std::atomic<std::size_t> *counter = closing_chunk->op.arg.active_counter;
                        delete target_stream;
                        if (counter != nullptr) {
                            counter->fetch_sub(1, std::memory_order_release);
                        }
                    }

                    finished_queued_chunks += static_cast<std::size_t>(run_count);
                    for (int i = 0; i < run_count; ++i) {
                        recycle_chunk(run[i]);
                    }
                    break;
                }

                case OpKind::CloseStream: {
                    Stream *stream = op->stream;
                    if (stream != nullptr) {
                        if (stream->fd >= 0) {
                            ::close(stream->fd);
                            stream->fd = -1;
                        }
                        delete stream;
                    }
                    if (op->arg.active_counter != nullptr) {
                        op->arg.active_counter->fetch_sub(1, std::memory_order_release);
                    }
                    recycle_op(op);
                    break;
                }

                case OpKind::CloseFd: {
                    if (op->fd >= 0) {
                        ::close(op->fd);
                    }
                    if (op->arg.active_counter != nullptr) {
                        op->arg.active_counter->fetch_sub(1, std::memory_order_release);
                    }
                    recycle_op(op);
                    break;
                }
            }
        }

        Chunk *excess_chunks_head = nullptr;
        lock.lock();
        FIBER_ASSERT(queued_chunks_ >= finished_queued_chunks);
        queued_chunks_ -= finished_queued_chunks;
        if (recycled_chunks_head != nullptr) {
            const std::size_t can_cache = (!stopping_ && free_chunk_count_ < max_cached_chunks_)
                                                  ? (max_cached_chunks_ - free_chunk_count_)
                                                  : 0;
            if (can_cache == 0) {
                excess_chunks_head = recycled_chunks_head;
            } else if (recycled_chunks_count <= can_cache) {
                recycled_chunks_tail->op.next = free_head_ != nullptr ? &free_head_->op : nullptr;
                free_head_ = recycled_chunks_head;
                free_chunk_count_ += recycled_chunks_count;
            } else {
                Chunk *keep_tail = recycled_chunks_head;
                for (std::size_t i = 1; i < can_cache; ++i) {
                    keep_tail = chunk_from_op(keep_tail->op.next);
                }
                excess_chunks_head = chunk_from_op(keep_tail->op.next);
                keep_tail->op.next = free_head_ != nullptr ? &free_head_->op : nullptr;
                free_head_ = recycled_chunks_head;
                free_chunk_count_ += can_cache;
            }
        }
        while (recycled_ops_head != nullptr) {
            OpNode *op = recycled_ops_head;
            recycled_ops_head = op->next;
            if (free_op_count_ < kMaxCachedOpNodes) {
                op->next = free_op_head_;
                free_op_head_ = op;
                ++free_op_count_;
            } else {
                delete op;
            }
        }
        writing_batch_ = false;
        if (pending_head_ == nullptr) {
            drain_cv_.notify_all();
        }
        if (excess_chunks_head != nullptr) {
            lock.unlock();
            while (excess_chunks_head != nullptr) {
                Chunk *chunk = excess_chunks_head;
                excess_chunks_head = chunk_from_op(chunk->op.next);
                delete chunk;
            }
            lock.lock();
        }
    }
}

void QuicQlogAsyncWriter::write_all_fd(int fd, const char *data, std::size_t len) noexcept {
    std::size_t written = 0;
    while (written < len) {
        const ssize_t rc = ::write(fd, data + written, len - written);
        if (rc > 0) {
            written += static_cast<std::size_t>(rc);
            continue;
        }
        if (rc < 0 && errno == EINTR) {
            continue;
        }
        write_errors_.fetch_add(1, std::memory_order_relaxed);
        return;
    }
}

void QuicQlogAsyncWriter::writev_all_fd(int fd, iovec *iovs, int iov_count) noexcept {
    int idx = 0;
    while (idx < iov_count) {
        const ssize_t rc = ::writev(fd, iovs + idx, iov_count - idx);
        if (rc > 0) {
            std::size_t remaining = static_cast<std::size_t>(rc);
            while (idx < iov_count && remaining >= iovs[idx].iov_len) {
                remaining -= iovs[idx].iov_len;
                ++idx;
            }
            if (idx < iov_count && remaining > 0) {
                iovs[idx].iov_base = static_cast<char *>(iovs[idx].iov_base) + remaining;
                iovs[idx].iov_len -= remaining;
            }
            continue;
        }
        if (rc < 0 && errno == EINTR) {
            continue;
        }
        write_errors_.fetch_add(1, std::memory_order_relaxed);
        return;
    }
}

QuicQlogAsyncFileSink::QuicQlogAsyncFileSink(QuicQlogAsyncWriter &writer, int fd, std::size_t max_bytes,
                                             std::atomic<std::size_t> *active_counter) noexcept :
    writer_(&writer), fd_(fd), max_bytes_(max_bytes), active_counter_(active_counter) {}

QuicQlogAsyncFileSink::QuicQlogAsyncFileSink(QuicQlogAsyncWriter &writer, QuicQlogAsyncWriter::Stream *stream,
                                             std::size_t max_bytes, std::atomic<std::size_t> *active_counter) noexcept :
    writer_(&writer), stream_(stream), max_bytes_(max_bytes), active_counter_(active_counter) {}

QuicQlogAsyncFileSink::~QuicQlogAsyncFileSink() { close(); }

QuicQlogSink QuicQlogAsyncFileSink::as_sink() noexcept {
    static const QuicQlogSinkOps kOps{
            .write_record = &QuicQlogAsyncFileSink::write_record_thunk,
            .flush = &QuicQlogAsyncFileSink::flush_thunk,
            .destroy = &QuicQlogAsyncFileSink::destroy_thunk,
            .close_and_destroy = &QuicQlogAsyncFileSink::destroy_thunk,
    };
    return QuicQlogSink{
            .ctx = this,
            .ops = &kOps,
    };
}

bool QuicQlogAsyncFileSink::write_record(const char *data, std::size_t len) noexcept {
    if (writer_ == nullptr || (stream_ == nullptr && fd_ < 0) || limit_reached_ || (data == nullptr && len != 0)) {
        ++dropped_records_;
        if (writer_ != nullptr) {
            writer_->record_dropped_record();
        }
        return false;
    }
    if (len == 0) {
        return true;
    }
    if (len > QuicQlogAsyncWriter::kChunkDataCapacity) {
        ++dropped_records_;
        writer_->record_dropped_record();
        return false;
    }
    if (max_bytes_ != 0 && (len > max_bytes_ || total_written_ > max_bytes_ - len)) {
        limit_reached_ = true;
        ++dropped_records_;
        writer_->record_dropped_record();
        return false;
    }

    if (current_chunk_ != nullptr && current_chunk_->len + len > QuicQlogAsyncWriter::kChunkDataCapacity) {
        current_chunk_ = writer_->submit_and_acquire_chunk(stream_, fd_, current_chunk_);
        if (current_chunk_ == nullptr) {
            ++dropped_records_;
            writer_->record_dropped_record();
            return false;
        }
    } else if (current_chunk_ == nullptr) {
        current_chunk_ = writer_->acquire_chunk();
        if (current_chunk_ == nullptr) {
            ++dropped_records_;
            writer_->record_dropped_record();
            return false;
        }
    }

    std::memcpy(current_chunk_->data.data() + current_chunk_->len, data, len);
    current_chunk_->len += static_cast<std::uint32_t>(len);
    total_written_ += len;
    return true;
}

void QuicQlogAsyncFileSink::flush() noexcept {
    if (writer_ == nullptr || (stream_ == nullptr && fd_ < 0) || current_chunk_ == nullptr ||
        current_chunk_->len == 0) {
        return;
    }
    if (stream_ != nullptr) {
        writer_->submit_chunk(stream_, current_chunk_);
    } else {
        writer_->submit_chunk(fd_, current_chunk_);
    }
    current_chunk_ = nullptr;
}

void QuicQlogAsyncFileSink::close() noexcept {
    if (stream_ == nullptr && fd_ < 0 && current_chunk_ == nullptr && active_counter_ == nullptr) {
        return;
    }
    QuicQlogAsyncWriter::Stream *stream = stream_;
    stream_ = nullptr;
    const int fd = fd_;
    fd_ = -1;
    QuicQlogAsyncWriter::Chunk *chunk = current_chunk_;
    current_chunk_ = nullptr;
    std::atomic<std::size_t> *counter = active_counter_;
    active_counter_ = nullptr;

    if (writer_ != nullptr) {
        if (stream != nullptr) {
            writer_->submit_close(stream, chunk, counter);
        } else {
            writer_->submit_close(fd, chunk, counter);
        }
    } else {
        if (stream != nullptr) {
            if (stream->fd >= 0) {
                ::close(stream->fd);
            }
            delete stream;
        } else if (fd >= 0) {
            ::close(fd);
        }
        delete chunk;
        if (counter != nullptr) {
            counter->fetch_sub(1, std::memory_order_release);
        }
    }
}

bool QuicQlogAsyncFileSink::write_record_thunk(void *ctx, const char *data, std::size_t len) noexcept {
    return static_cast<QuicQlogAsyncFileSink *>(ctx)->write_record(data, len);
}

void QuicQlogAsyncFileSink::flush_thunk(void *ctx) noexcept { static_cast<QuicQlogAsyncFileSink *>(ctx)->flush(); }

void QuicQlogAsyncFileSink::destroy_thunk(void *ctx) noexcept { delete static_cast<QuicQlogAsyncFileSink *>(ctx); }

QuicQlogDirectoryFactory::QuicQlogDirectoryFactory(Options options) noexcept :
    options_(std::move(options)), instance_id_(g_next_factory_instance_id.fetch_add(1, std::memory_order_relaxed)) {
    if (options_.async_writer && !options_.directory.empty() && options_.sample_rate != 0) {
        auto *writer = new (std::nothrow) QuicQlogAsyncWriter(QuicQlogAsyncWriter::Options{
                .max_queued_chunks = options_.async_max_queued_chunks,
                .max_staging_chunks = options_.async_max_queued_chunks > 0 ? options_.max_active_traces : 0,
                .max_cached_chunks = options_.async_max_cached_chunks,
        });
        if (writer != nullptr && writer->start()) {
            async_writer_.reset(writer);
        } else {
            delete writer;
        }
    }
}

QuicQlogDirectoryFactory::~QuicQlogDirectoryFactory() {
    if (async_writer_) {
        async_writer_->stop();
    }
    FIBER_ASSERT(active_traces_.load(std::memory_order_acquire) == 0);
}

void QuicQlogDirectoryFactory::drain() noexcept {
    if (async_writer_) {
        async_writer_->drain();
    }
}

QuicQlogFactory QuicQlogDirectoryFactory::factory() noexcept {
    return QuicQlogFactory{
            .ctx = this,
            .open_connection = &QuicQlogDirectoryFactory::open_connection_thunk,
    };
}

bool QuicQlogDirectoryFactory::try_acquire_active_slot() noexcept {
    if (options_.max_active_traces == 0) {
        return false;
    }
    std::size_t current = active_traces_.load(std::memory_order_relaxed);
    while (current < options_.max_active_traces) {
        if (active_traces_.compare_exchange_weak(current, current + 1, std::memory_order_relaxed,
                                                 std::memory_order_relaxed)) {
            return true;
        }
    }
    return false;
}

QuicQlogSink QuicQlogDirectoryFactory::open_connection(QuicConnectionRole role, const QuicConnectionId &odcid,
                                                       const net::SocketAddress & /*remote_addr*/,
                                                       std::uint32_t /*version*/) noexcept {
    if (options_.directory.empty() || options_.sample_rate == 0) {
        return {};
    }
    if (options_.sample_rate > 1) {
        if (g_qlog_sample_state.factory_id != instance_id_) {
            g_qlog_sample_state.factory_id = instance_id_;
            g_qlog_sample_state.counter = 0;
        }
        const std::uint64_t seq = g_qlog_sample_state.counter++;
        if ((seq % options_.sample_rate) != 0) {
            return {};
        }
    }
    if (!try_acquire_active_slot()) {
        rejected_traces_.fetch_add(1, std::memory_order_relaxed);
        return {};
    }

    char path[PATH_MAX];
    std::size_t path_len = 0;
    const std::uint64_t seq = trace_seq_.fetch_add(1, std::memory_order_relaxed);
    if (!build_trace_file_path(options_.directory, role, odcid, seq, path, sizeof(path), path_len)) {
        active_traces_.fetch_sub(1, std::memory_order_relaxed);
        rejected_traces_.fetch_add(1, std::memory_order_relaxed);
        return {};
    }

    if (async_writer_) {
        QuicQlogAsyncWriter::Stream *stream = async_writer_->submit_open(path, path_len);
        if (stream == nullptr) {
            active_traces_.fetch_sub(1, std::memory_order_relaxed);
            rejected_traces_.fetch_add(1, std::memory_order_relaxed);
            return {};
        }
        auto *sink = new (std::nothrow)
                QuicQlogAsyncFileSink(*async_writer_, stream, options_.max_bytes_per_trace, &active_traces_);
        if (sink == nullptr) {
            async_writer_->submit_close(stream, nullptr, &active_traces_);
            rejected_traces_.fetch_add(1, std::memory_order_relaxed);
            return {};
        }
        opened_traces_.fetch_add(1, std::memory_order_relaxed);
        return sink->as_sink();
    }

    const int fd = ::open(path, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) {
        active_traces_.fetch_sub(1, std::memory_order_relaxed);
        rejected_traces_.fetch_add(1, std::memory_order_relaxed);
        return {};
    }

    auto *sink = new (std::nothrow) QuicQlogFileSink(fd, options_.max_bytes_per_trace, &active_traces_);
    if (sink == nullptr) {
        ::close(fd);
        active_traces_.fetch_sub(1, std::memory_order_relaxed);
        rejected_traces_.fetch_add(1, std::memory_order_relaxed);
        return {};
    }

    opened_traces_.fetch_add(1, std::memory_order_relaxed);
    return sink->as_sink();
}

QuicQlogSink QuicQlogDirectoryFactory::open_connection_thunk(void *ctx, QuicConnectionRole role,
                                                             const QuicConnectionId &odcid,
                                                             const net::SocketAddress &remote_addr,
                                                             std::uint32_t version) noexcept {
    return static_cast<QuicQlogDirectoryFactory *>(ctx)->open_connection(role, odcid, remote_addr, version);
}

} // namespace fiber::quic
