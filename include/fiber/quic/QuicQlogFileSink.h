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

#include "../common/NonCopyable.h"
#include "../common/NonMovable.h"
#include "QuicQlog.h"

namespace fiber::quic {

inline constexpr std::size_t kQuicQlogFileSinkBufferSize = 64ULL * 1024ULL;
inline constexpr std::size_t kQuicQlogAsyncChunkSize = 16ULL * 1024ULL;
inline constexpr std::size_t kQuicQlogDefaultMaxActiveTraces = 64;
inline constexpr std::size_t kQuicQlogDefaultMaxBytesPerTrace = 64ULL * 1024ULL * 1024ULL;
inline constexpr std::size_t kQuicQlogDefaultAsyncMaxQueuedChunks = 512;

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
    std::array<char, kQuicQlogFileSinkBufferSize> buf_{};
};

// Background single-thread writer for QLog file chunks. Isolates POSIX write()/close()
// and page-cache stalls from EventLoop threads using a bounded pool of 16 KiB chunks.
// When the chunk pool is saturated, new records are dropped and counted rather than blocking.
class QuicQlogAsyncWriter : public common::NonCopyable, public common::NonMovable {
public:
    struct Options {
        std::size_t max_queued_chunks = kQuicQlogDefaultAsyncMaxQueuedChunks;
    };

    struct Chunk {
        Chunk *next = nullptr;
        int fd = -1;
        std::size_t len = 0;
        std::atomic<std::size_t> *active_counter = nullptr;
        bool close_fd = false;
        bool ephemeral = false;
        std::array<char, kQuicQlogAsyncChunkSize> data{};
    };

    QuicQlogAsyncWriter() noexcept;
    explicit QuicQlogAsyncWriter(Options options) noexcept;
    ~QuicQlogAsyncWriter();

    [[nodiscard]] bool start() noexcept;
    [[nodiscard]] Chunk *acquire_chunk() noexcept;
    void submit_chunk(int fd, Chunk *chunk) noexcept;
    void submit_close(int fd, Chunk *chunk, std::atomic<std::size_t> *active_counter) noexcept;
    void record_dropped_record() noexcept { dropped_records_.fetch_add(1, std::memory_order_relaxed); }

    // Blocks until all previously submitted writes and closes complete.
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

private:
    static void *worker_entry(void *ctx) noexcept;
    void writer_loop() noexcept;
    void write_all_fd(int fd, const char *data, std::size_t len) noexcept;

    std::size_t max_queued_chunks_ = kQuicQlogDefaultAsyncMaxQueuedChunks;
    std::mutex mu_{};
    std::condition_variable cv_{};
    std::condition_variable drain_cv_{};
    Chunk *free_head_ = nullptr;
    Chunk *pending_head_ = nullptr;
    Chunk *pending_tail_ = nullptr;
    std::size_t allocated_chunks_ = 0;
    std::size_t pending_count_ = 0;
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
    int fd_ = -1;
    std::size_t max_bytes_ = kQuicQlogDefaultMaxBytesPerTrace;
    std::size_t total_written_ = 0;
    std::uint64_t dropped_records_ = 0;
    std::atomic<std::size_t> *active_counter_ = nullptr;
    QuicQlogAsyncWriter::Chunk *current_chunk_ = nullptr;
    bool limit_reached_ = false;
};

// Directory-backed QLog factory naming files as <dir>/<odcid_hex>_<server|client>.sqlog.
// Thread-safe across worker loops: sampling, active-trace caps, and fallback sequence
// counters use lock-free atomics. Must outlive all QuicQlogFileSink instances it opens.
class QuicQlogDirectoryFactory : public common::NonCopyable, public common::NonMovable {
public:
    struct Options {
        std::string directory{};
        // 0 disables tracing; 1 traces every connection; N traces 1 in N connections.
        std::uint32_t sample_rate = 1;
        std::size_t max_active_traces = kQuicQlogDefaultMaxActiveTraces;
        std::size_t max_bytes_per_trace = kQuicQlogDefaultMaxBytesPerTrace;
        // When true, writes are offloaded to a background QuicQlogAsyncWriter thread.
        bool async_writer = false;
        std::size_t async_max_queued_chunks = kQuicQlogDefaultAsyncMaxQueuedChunks;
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

    Options options_{};
    std::unique_ptr<QuicQlogAsyncWriter> async_writer_{};
    std::atomic<std::uint64_t> seen_connections_{0};
    std::atomic<std::uint64_t> fallback_seq_{0};
    std::atomic<std::size_t> active_traces_{0};
    std::atomic<std::uint64_t> opened_traces_{0};
    std::atomic<std::uint64_t> rejected_traces_{0};
};

} // namespace fiber::quic

#endif // FIBER_ENABLE_QLOG

#endif // FIBER_QUIC_QUIC_QLOG_FILE_SINK_H
