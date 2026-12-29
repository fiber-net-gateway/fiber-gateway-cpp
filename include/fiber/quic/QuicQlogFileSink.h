#ifndef FIBER_QUIC_QUIC_QLOG_FILE_SINK_H
#define FIBER_QUIC_QUIC_QLOG_FILE_SINK_H

#ifndef FIBER_ENABLE_QLOG
#define FIBER_ENABLE_QLOG 0
#endif

#if FIBER_ENABLE_QLOG

#include <array>
#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <pthread.h>
#include <string>
#include <sys/uio.h>

#include "../common/NonCopyable.h"
#include "../common/NonMovable.h"
#include "QuicQlog.h"

namespace fiber::quic {

inline constexpr std::size_t kQuicQlogFileSinkBufferSize = 64ULL * 1024ULL;
inline constexpr std::size_t kQuicQlogAsyncChunkSize = 16ULL * 1024ULL;
inline constexpr std::size_t kQuicQlogDefaultMaxActiveTraces = 64;
inline constexpr std::size_t kQuicQlogDefaultMaxBytesPerTrace = 64ULL * 1024ULL * 1024ULL;
inline constexpr std::size_t kQuicQlogDefaultAsyncMaxQueuedChunks = 512;
inline constexpr std::size_t kQuicQlogDefaultAsyncMaxCachedChunks = 64;

// Single-connection buffered POSIX file sink for QLog JSON-SEQ records.
// Enforces a hard per-trace byte limit so runaway connections cannot exhaust disk.
class QuicQlogFileSink : public common::NonCopyable, public common::NonMovable {
public:
    QuicQlogFileSink(int fd, std::size_t max_bytes, std::atomic<std::size_t> *active_counter = nullptr) noexcept;
    ~QuicQlogFileSink();

    [[nodiscard]] QuicQlogSink as_sink() noexcept;
    [[nodiscard]] bool write_record(const char *data, std::size_t len) noexcept;
    void flush() noexcept;
    void close() noexcept;

    [[nodiscard]] std::size_t total_written() const noexcept { return total_written_; }
    [[nodiscard]] std::uint64_t dropped_records() const noexcept { return dropped_records_; }
    [[nodiscard]] bool limit_reached() const noexcept { return limit_reached_; }
    [[nodiscard]] bool failed() const noexcept { return failed_; }

private:
    static bool write_record_thunk(void *ctx, const char *data, std::size_t len) noexcept;
    static void flush_thunk(void *ctx) noexcept;
    static void destroy_thunk(void *ctx) noexcept;
    [[nodiscard]] bool write_all_fd(const char *data, std::size_t len) noexcept;

    int fd_ = -1;
    std::size_t max_bytes_ = kQuicQlogDefaultMaxBytesPerTrace;
    std::size_t total_written_ = 0;
    std::size_t buf_used_ = 0;
    std::uint64_t dropped_records_ = 0;
    std::atomic<std::size_t> *active_counter_ = nullptr;
    bool limit_reached_ = false;
    bool failed_ = false;
    std::array<char, kQuicQlogFileSinkBufferSize> buf_;
};

// Background single-thread writer for QLog files. Isolates POSIX open()/writev()/close()
// and page-cache stalls from EventLoop threads using a bounded pool of 16 KiB chunks
// and lightweight 32 B control operation nodes. When the chunk pool is saturated,
// new records are dropped and counted rather than blocking.
class QuicQlogAsyncWriter : public common::NonCopyable, public common::NonMovable {
public:
    struct Options {
        // Maximum chunks queued/in-flight for background disk I/O.
        // 0 disables chunk allocation so records drop immediately under backpressure.
        std::size_t max_queued_chunks = kQuicQlogDefaultAsyncMaxQueuedChunks;
        // Maximum active per-sink staging chunks, decoupled from the queued I/O
        // backlog. When 0, defaults to max_queued_chunks.
        std::size_t max_staging_chunks = 0;
        // Maximum idle chunks retained in the freelist after traffic peaks.
        // 0 disables idle caching (completed chunks are freed immediately).
        std::size_t max_cached_chunks = kQuicQlogDefaultAsyncMaxCachedChunks;
    };

    // Opaque per-trace descriptor whose file descriptor is opened and closed
    // exclusively on the writer thread (or inline after the writer stops).
    struct Stream {
        int fd = -1;
        bool failed = false;
    };

    enum class OpKind : std::uint8_t {
        WriteChunk,
        OpenStream,
        CloseStream,
        CloseFd,
    };

    struct OpNode {
        OpNode *next = nullptr;
        Stream *stream = nullptr;
        union Arg {
            std::atomic<std::size_t> *active_counter;
            char *open_path;
        } arg{};
        int fd = -1;
        OpKind kind = OpKind::CloseFd;
    };
    static_assert(sizeof(OpNode) == 32);

    static constexpr std::size_t kChunkHeaderSize = sizeof(OpNode) + sizeof(std::uint32_t) + 4;
    static constexpr std::size_t kChunkDataCapacity = kQuicQlogAsyncChunkSize - kChunkHeaderSize;

    struct Chunk {
        OpNode op{};
        std::uint32_t len = 0;
        bool close_after_write = false;
        std::uint8_t pad_[3]{};
        // Intentionally uninitialized to avoid zero-filling 16 KiB on allocation.
        std::array<char, kChunkDataCapacity> data;
    };
    static_assert(offsetof(Chunk, op) == 0);
    static_assert(sizeof(Chunk) == kQuicQlogAsyncChunkSize);

    QuicQlogAsyncWriter() noexcept;
    explicit QuicQlogAsyncWriter(Options options) noexcept;
    ~QuicQlogAsyncWriter();

    [[nodiscard]] bool start() noexcept;
    [[nodiscard]] Stream *submit_open(const char *path, std::size_t path_len) noexcept;
    [[nodiscard]] Chunk *acquire_chunk() noexcept;
    void submit_chunk(int fd, Chunk *chunk) noexcept;
    void submit_chunk(Stream *stream, Chunk *chunk) noexcept;
    [[nodiscard]] Chunk *submit_and_acquire_chunk(Stream *stream, int fd, Chunk *chunk) noexcept;
    void submit_close(int fd, Chunk *chunk, std::atomic<std::size_t> *active_counter) noexcept;
    void submit_close(Stream *stream, Chunk *chunk, std::atomic<std::size_t> *active_counter) noexcept;
    void record_dropped_record() noexcept { dropped_records_.fetch_add(1, std::memory_order_relaxed); }

    // Blocks until all previously submitted opens, writes, and closes complete.
    void drain() noexcept;
    void stop() noexcept;

    [[nodiscard]] std::uint64_t written_chunks() const noexcept {
        return written_chunks_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] std::uint64_t dropped_chunks() const noexcept {
        return dropped_chunks_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] std::uint64_t dropped_records() const noexcept {
        return dropped_records_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] std::uint64_t write_errors() const noexcept { return write_errors_.load(std::memory_order_relaxed); }
    [[nodiscard]] std::size_t staged_chunks() const noexcept;
    [[nodiscard]] std::size_t queued_chunks() const noexcept;
    [[nodiscard]] std::size_t cached_chunks() const noexcept;

private:
    static void *worker_entry(void *ctx) noexcept;
    void writer_loop() noexcept;
    void write_all_fd(int fd, const char *data, std::size_t len) noexcept;
    void writev_all_fd(int fd, iovec *iovs, int iov_count) noexcept;
    void enqueue_op_locked(OpNode *op, bool &notify) noexcept;
    [[nodiscard]] OpNode *acquire_op_locked() noexcept;
    [[nodiscard]] Chunk *pop_cached_chunk_locked() noexcept;
    [[nodiscard]] bool try_cache_chunk_locked(Chunk *chunk) noexcept;
    void submit_chunk_impl(Stream *stream, int fd, Chunk *chunk) noexcept;
    void submit_close_impl(Stream *stream, int fd, Chunk *chunk, std::atomic<std::size_t> *active_counter) noexcept;

    static constexpr std::size_t kMaxCachedOpNodes = 256;

    std::size_t max_queued_chunks_ = kQuicQlogDefaultAsyncMaxQueuedChunks;
    std::size_t max_staging_chunks_ = kQuicQlogDefaultAsyncMaxQueuedChunks;
    std::size_t max_cached_chunks_ = kQuicQlogDefaultAsyncMaxCachedChunks;
    mutable std::mutex mu_{};
    std::condition_variable cv_{};
    std::condition_variable drain_cv_{};
    Chunk *free_head_ = nullptr;
    std::size_t free_chunk_count_ = 0;
    OpNode *free_op_head_ = nullptr;
    std::size_t free_op_count_ = 0;
    OpNode *pending_head_ = nullptr;
    OpNode *pending_tail_ = nullptr;
    std::size_t staged_chunks_ = 0;
    std::size_t queued_chunks_ = 0;
    bool writing_batch_ = false;
    bool stopping_ = false;
    bool worker_exited_ = true;
    bool worker_started_ = false;
    pthread_t worker_{};
    std::atomic<std::uint64_t> written_chunks_{0};
    std::atomic<std::uint64_t> dropped_chunks_{0};
    std::atomic<std::uint64_t> dropped_records_{0};
    std::atomic<std::uint64_t> write_errors_{0};
};

// Single-connection non-blocking QLog sink that stages records into 16 KiB chunks
// and hands them off to a shared QuicQlogAsyncWriter.
class QuicQlogAsyncFileSink : public common::NonCopyable, public common::NonMovable {
public:
    QuicQlogAsyncFileSink(QuicQlogAsyncWriter &writer, int fd, std::size_t max_bytes,
                          std::atomic<std::size_t> *active_counter = nullptr) noexcept;
    QuicQlogAsyncFileSink(QuicQlogAsyncWriter &writer, QuicQlogAsyncWriter::Stream *stream, std::size_t max_bytes,
                          std::atomic<std::size_t> *active_counter = nullptr) noexcept;
    ~QuicQlogAsyncFileSink();

    [[nodiscard]] QuicQlogSink as_sink() noexcept;
    [[nodiscard]] bool write_record(const char *data, std::size_t len) noexcept;
    void flush() noexcept;
    void close() noexcept;

    [[nodiscard]] std::size_t total_written() const noexcept { return total_written_; }
    [[nodiscard]] std::uint64_t dropped_records() const noexcept { return dropped_records_; }
    [[nodiscard]] bool limit_reached() const noexcept { return limit_reached_; }

private:
    static bool write_record_thunk(void *ctx, const char *data, std::size_t len) noexcept;
    static void flush_thunk(void *ctx) noexcept;
    static void destroy_thunk(void *ctx) noexcept;

    QuicQlogAsyncWriter *writer_ = nullptr;
    QuicQlogAsyncWriter::Stream *stream_ = nullptr;
    int fd_ = -1;
    std::size_t max_bytes_ = kQuicQlogDefaultMaxBytesPerTrace;
    std::size_t total_written_ = 0;
    std::uint64_t dropped_records_ = 0;
    std::atomic<std::size_t> *active_counter_ = nullptr;
    QuicQlogAsyncWriter::Chunk *current_chunk_ = nullptr;
    bool limit_reached_ = false;
};

// Directory-backed QLog factory naming files as <dir>/<odcid_hex>_<seq>_<server|client>.sqlog.
// Thread-safe across worker loops: sampling uses a per-thread counter and trace
// limits use cache-line-separated atomics. Must outlive all sinks it opens.
class QuicQlogDirectoryFactory : public common::NonCopyable, public common::NonMovable {
public:
    struct Options {
        std::string directory{};
        // 0 disables tracing; 1 traces every connection; N traces 1 in N connections.
        std::uint32_t sample_rate = 1;
        std::size_t max_active_traces = kQuicQlogDefaultMaxActiveTraces;
        std::size_t max_bytes_per_trace = kQuicQlogDefaultMaxBytesPerTrace;
        // Offload open/writev/close to a background QuicQlogAsyncWriter thread by default.
        bool async_writer = true;
        std::size_t async_max_queued_chunks = kQuicQlogDefaultAsyncMaxQueuedChunks;
        std::size_t async_max_cached_chunks = kQuicQlogDefaultAsyncMaxCachedChunks;
    };

    explicit QuicQlogDirectoryFactory(Options options) noexcept;
    ~QuicQlogDirectoryFactory();

    [[nodiscard]] QuicQlogFactory factory() noexcept;
    [[nodiscard]] QuicQlogSink open_connection(QuicConnectionRole role, const QuicConnectionId &odcid,
                                               const net::SocketAddress &remote_addr, std::uint32_t version) noexcept;
    void drain() noexcept;

    [[nodiscard]] std::size_t active_traces() const noexcept { return active_traces_.load(std::memory_order_relaxed); }
    [[nodiscard]] std::uint64_t opened_traces() const noexcept {
        return opened_traces_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] std::uint64_t rejected_traces() const noexcept {
        return rejected_traces_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] std::uint64_t async_dropped_records() const noexcept {
        return async_writer_ ? async_writer_->dropped_records() : 0;
    }
    [[nodiscard]] std::uint64_t async_dropped_chunks() const noexcept {
        return async_writer_ ? async_writer_->dropped_chunks() : 0;
    }

private:
    static QuicQlogSink open_connection_thunk(void *ctx, QuicConnectionRole role, const QuicConnectionId &odcid,
                                              const net::SocketAddress &remote_addr, std::uint32_t version) noexcept;
    [[nodiscard]] bool try_acquire_active_slot() noexcept;

    // Read-only after construction.
    Options options_{};
    std::uint64_t instance_id_ = 0;
    std::unique_ptr<QuicQlogAsyncWriter> async_writer_{};

    // Mutable counters isolated from read-only config fields to avoid false sharing.
    alignas(64) std::atomic<std::uint64_t> trace_seq_{0};
    std::atomic<std::size_t> active_traces_{0};
    std::atomic<std::uint64_t> opened_traces_{0};
    std::atomic<std::uint64_t> rejected_traces_{0};
};

} // namespace fiber::quic

#endif // FIBER_ENABLE_QLOG

#endif // FIBER_QUIC_QUIC_QLOG_FILE_SINK_H
