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
                                         const QuicConnectionId &odcid, std::uint64_t fallback_seq, char *out,
                                         std::size_t out_cap) noexcept {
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
        char hex[kMaxConnectionIdLength * 2]{};
        const std::uint8_t *bytes = odcid.data();
        for (std::size_t i = 0; i < odcid.size(); ++i) {
            hex[i * 2] = kHexDigits[(bytes[i] >> 4U) & 0x0fU];
            hex[(i * 2) + 1] = kHexDigits[bytes[i] & 0x0fU];
        }
        if (!append_slice(out, out_cap, pos, std::string_view(hex, odcid.size() * 2))) {
            return false;
        }
    } else {
        char seq_buf[32]{};
        auto [ptr, ec] = std::to_chars(seq_buf, seq_buf + sizeof(seq_buf), fallback_seq);
        if (ec != std::errc()) {
            return false;
        }
        if (!append_slice(out, out_cap, pos, "00_") ||
            !append_slice(out, out_cap, pos, std::string_view(seq_buf, static_cast<std::size_t>(ptr - seq_buf)))) {
            return false;
        }
    }
    const std::string_view suffix = role == QuicConnectionRole::Client ? "_client.sqlog" : "_server.sqlog";
    return append_slice(out, out_cap, pos, suffix);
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

QuicQlogAsyncWriter::QuicQlogAsyncWriter(Options options) noexcept : max_queued_chunks_(options.max_queued_chunks) {}

QuicQlogAsyncWriter::~QuicQlogAsyncWriter() { stop(); }

bool QuicQlogAsyncWriter::start() noexcept {
    std::lock_guard<std::mutex> lock(mu_);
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

QuicQlogAsyncWriter::Chunk *QuicQlogAsyncWriter::acquire_chunk() noexcept {
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (stopping_ || worker_exited_) {
            dropped_chunks_.fetch_add(1, std::memory_order_relaxed);
            return nullptr;
        }
        if (free_head_ != nullptr) {
            Chunk *chunk = free_head_;
            free_head_ = chunk->next;
            chunk->next = nullptr;
            chunk->fd = -1;
            chunk->len = 0;
            chunk->active_counter = nullptr;
            chunk->close_fd = false;
            chunk->ephemeral = false;
            return chunk;
        }
        if (allocated_chunks_ >= max_queued_chunks_) {
            dropped_chunks_.fetch_add(1, std::memory_order_relaxed);
            return nullptr;
        }
        ++allocated_chunks_;
    }

    auto *chunk = new (std::nothrow) Chunk{};
    if (chunk == nullptr) {
        std::lock_guard<std::mutex> lock(mu_);
        --allocated_chunks_;
        dropped_chunks_.fetch_add(1, std::memory_order_relaxed);
        return nullptr;
    }
    return chunk;
}

void QuicQlogAsyncWriter::submit_chunk(int fd, Chunk *chunk) noexcept {
    if (chunk == nullptr) {
        return;
    }
    bool notify = false;
    bool destroy_chunk = false;
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (stopping_ || worker_exited_ || fd < 0 || chunk->len == 0) {
            if (chunk->ephemeral || stopping_ || worker_exited_) {
                if (!chunk->ephemeral && allocated_chunks_ > 0) {
                    --allocated_chunks_;
                }
                destroy_chunk = true;
            } else {
                chunk->next = free_head_;
                free_head_ = chunk;
            }
        } else {
            chunk->fd = fd;
            chunk->close_fd = false;
            chunk->active_counter = nullptr;
            chunk->next = nullptr;
            notify = (pending_head_ == nullptr);
            if (pending_tail_ != nullptr) {
                pending_tail_->next = chunk;
            } else {
                pending_head_ = chunk;
            }
            pending_tail_ = chunk;
            ++pending_count_;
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

void QuicQlogAsyncWriter::submit_close(int fd, Chunk *chunk, std::atomic<std::size_t> *active_counter) noexcept {
    if (fd < 0 && chunk == nullptr) {
        if (active_counter != nullptr) {
            active_counter->fetch_sub(1, std::memory_order_release);
        }
        return;
    }
    if (chunk == nullptr) {
        chunk = new (std::nothrow) Chunk{};
        if (chunk == nullptr) {
            drain();
            if (fd >= 0) {
                ::close(fd);
            }
            if (active_counter != nullptr) {
                active_counter->fetch_sub(1, std::memory_order_release);
            }
            return;
        }
        chunk->ephemeral = true;
        chunk->len = 0;
    }

    bool notify = false;
    bool run_inline = false;
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (worker_exited_) {
            run_inline = true;
            if (!chunk->ephemeral && allocated_chunks_ > 0) {
                --allocated_chunks_;
            }
        } else {
            chunk->fd = fd;
            chunk->close_fd = true;
            chunk->active_counter = active_counter;
            chunk->next = nullptr;
            notify = (pending_head_ == nullptr);
            if (pending_tail_ != nullptr) {
                pending_tail_->next = chunk;
            } else {
                pending_head_ = chunk;
            }
            pending_tail_ = chunk;
            ++pending_count_;
        }
    }
    if (run_inline) {
        if (fd >= 0 && chunk->len > 0) {
            write_all_fd(fd, chunk->data.data(), chunk->len);
        }
        if (fd >= 0) {
            ::close(fd);
        }
        if (active_counter != nullptr) {
            active_counter->fetch_sub(1, std::memory_order_release);
        }
        delete chunk;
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
        std::lock_guard<std::mutex> lock(mu_);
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
    std::lock_guard<std::mutex> lock(mu_);
    worker_exited_ = true;
    while (free_head_ != nullptr) {
        Chunk *chunk = free_head_;
        free_head_ = chunk->next;
        delete chunk;
    }
    allocated_chunks_ = 0;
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

        Chunk *batch = pending_head_;
        pending_head_ = nullptr;
        pending_tail_ = nullptr;
        pending_count_ = 0;
        writing_batch_ = true;
        lock.unlock();

        Chunk *recycled_head = nullptr;
        Chunk *recycled_tail = nullptr;
        while (batch != nullptr) {
            Chunk *chunk = batch;
            batch = chunk->next;
            chunk->next = nullptr;

            if (chunk->fd >= 0 && chunk->len > 0) {
                write_all_fd(chunk->fd, chunk->data.data(), chunk->len);
                written_chunks_.fetch_add(1, std::memory_order_relaxed);
            }
            if (chunk->close_fd) {
                if (chunk->fd >= 0) {
                    ::close(chunk->fd);
                }
                if (chunk->active_counter != nullptr) {
                    chunk->active_counter->fetch_sub(1, std::memory_order_release);
                }
            }

            if (chunk->ephemeral) {
                delete chunk;
            } else {
                chunk->fd = -1;
                chunk->len = 0;
                chunk->close_fd = false;
                chunk->active_counter = nullptr;
                if (recycled_tail != nullptr) {
                    recycled_tail->next = chunk;
                } else {
                    recycled_head = chunk;
                }
                recycled_tail = chunk;
            }
        }

        lock.lock();
        if (recycled_tail != nullptr) {
            recycled_tail->next = free_head_;
            free_head_ = recycled_head;
        }
        writing_batch_ = false;
        if (pending_head_ == nullptr) {
            drain_cv_.notify_all();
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

QuicQlogAsyncFileSink::QuicQlogAsyncFileSink(QuicQlogAsyncWriter &writer, int fd, std::size_t max_bytes,
                                             std::atomic<std::size_t> *active_counter) noexcept :
    writer_(&writer), fd_(fd), max_bytes_(max_bytes), active_counter_(active_counter) {}

QuicQlogAsyncFileSink::~QuicQlogAsyncFileSink() { close(); }

QuicQlogSink QuicQlogAsyncFileSink::as_sink() noexcept {
    static const QuicQlogSinkOps kOps{
            .write_record = &QuicQlogAsyncFileSink::write_record_thunk,
            .flush = &QuicQlogAsyncFileSink::flush_thunk,
            .destroy = &QuicQlogAsyncFileSink::destroy_thunk,
    };
    return QuicQlogSink{
            .ctx = this,
            .ops = &kOps,
    };
}

bool QuicQlogAsyncFileSink::write_record(const char *data, std::size_t len) noexcept {
    if (writer_ == nullptr || fd_ < 0 || limit_reached_ || (data == nullptr && len != 0)) {
        ++dropped_records_;
        if (writer_ != nullptr) {
            writer_->record_dropped_record();
        }
        return false;
    }
    if (len == 0) {
        return true;
    }
    if (len > kQuicQlogAsyncChunkSize) {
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

    if (current_chunk_ != nullptr && current_chunk_->len + len > kQuicQlogAsyncChunkSize) {
        writer_->submit_chunk(fd_, current_chunk_);
        current_chunk_ = nullptr;
    }
    if (current_chunk_ == nullptr) {
        current_chunk_ = writer_->acquire_chunk();
        if (current_chunk_ == nullptr) {
            ++dropped_records_;
            writer_->record_dropped_record();
            return false;
        }
    }

    std::memcpy(current_chunk_->data.data() + current_chunk_->len, data, len);
    current_chunk_->len += len;
    total_written_ += len;
    return true;
}

void QuicQlogAsyncFileSink::flush() noexcept {
    if (writer_ == nullptr || fd_ < 0 || current_chunk_ == nullptr || current_chunk_->len == 0) {
        return;
    }
    writer_->submit_chunk(fd_, current_chunk_);
    current_chunk_ = nullptr;
}

void QuicQlogAsyncFileSink::close() noexcept {
    if (fd_ < 0 && current_chunk_ == nullptr && active_counter_ == nullptr) {
        return;
    }
    const int fd = fd_;
    fd_ = -1;
    QuicQlogAsyncWriter::Chunk *chunk = current_chunk_;
    current_chunk_ = nullptr;
    std::atomic<std::size_t> *counter = active_counter_;
    active_counter_ = nullptr;

    if (writer_ != nullptr) {
        writer_->submit_close(fd, chunk, counter);
    } else {
        if (fd >= 0) {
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

QuicQlogDirectoryFactory::QuicQlogDirectoryFactory(Options options) noexcept : options_(std::move(options)) {
    if (options_.async_writer && !options_.directory.empty() && options_.sample_rate != 0) {
        auto *writer = new (std::nothrow) QuicQlogAsyncWriter(QuicQlogAsyncWriter::Options{
                .max_queued_chunks = options_.async_max_queued_chunks,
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
    const std::uint64_t seq = seen_connections_.fetch_add(1, std::memory_order_relaxed);
    if ((seq % options_.sample_rate) != 0) {
        return {};
    }
    if (!try_acquire_active_slot()) {
        rejected_traces_.fetch_add(1, std::memory_order_relaxed);
        return {};
    }

    char path[PATH_MAX]{};
    const std::uint64_t fallback = odcid.empty() ? fallback_seq_.fetch_add(1, std::memory_order_relaxed) : 0;
    if (!build_trace_file_path(options_.directory, role, odcid, fallback, path, sizeof(path))) {
        active_traces_.fetch_sub(1, std::memory_order_relaxed);
        rejected_traces_.fetch_add(1, std::memory_order_relaxed);
        return {};
    }

    const int fd = ::open(path, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) {
        active_traces_.fetch_sub(1, std::memory_order_relaxed);
        rejected_traces_.fetch_add(1, std::memory_order_relaxed);
        return {};
    }

    if (async_writer_) {
        auto *sink = new (std::nothrow)
                QuicQlogAsyncFileSink(*async_writer_, fd, options_.max_bytes_per_trace, &active_traces_);
        if (sink == nullptr) {
            ::close(fd);
            active_traces_.fetch_sub(1, std::memory_order_relaxed);
            rejected_traces_.fetch_add(1, std::memory_order_relaxed);
            return {};
        }
        opened_traces_.fetch_add(1, std::memory_order_relaxed);
        return sink->as_sink();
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
