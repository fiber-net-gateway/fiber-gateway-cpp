#ifndef FIBER_QUIC_QUIC_QLOG_FILE_SINK_H
#define FIBER_QUIC_QUIC_QLOG_FILE_SINK_H

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string>

#include "../common/NonCopyable.h"
#include "../common/NonMovable.h"
#include "QuicQlog.h"

namespace fiber::quic {

inline constexpr std::size_t kQuicQlogFileSinkBufferSize = 64ULL * 1024ULL;
inline constexpr std::size_t kQuicQlogDefaultMaxActiveTraces = 64;
inline constexpr std::size_t kQuicQlogDefaultMaxBytesPerTrace = 64ULL * 1024ULL * 1024ULL;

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
    };

    explicit QuicQlogDirectoryFactory(Options options) noexcept;
    ~QuicQlogDirectoryFactory() = default;

    [[nodiscard]] QuicQlogFactory factory() noexcept;
    [[nodiscard]] QuicQlogSink open_connection(QuicConnectionRole role, const QuicConnectionId &odcid,
                                               const net::SocketAddress &remote_addr, std::uint32_t version) noexcept;

    [[nodiscard]] std::size_t active_traces() const noexcept { return active_traces_.load(std::memory_order_relaxed); }
    [[nodiscard]] std::uint64_t opened_traces() const noexcept {
        return opened_traces_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] std::uint64_t rejected_traces() const noexcept {
        return rejected_traces_.load(std::memory_order_relaxed);
    }

private:
    static QuicQlogSink open_connection_thunk(void *ctx, QuicConnectionRole role, const QuicConnectionId &odcid,
                                              const net::SocketAddress &remote_addr, std::uint32_t version) noexcept;
    [[nodiscard]] bool try_acquire_active_slot() noexcept;

    Options options_{};
    std::atomic<std::uint64_t> seen_connections_{0};
    std::atomic<std::uint64_t> fallback_seq_{0};
    std::atomic<std::size_t> active_traces_{0};
    std::atomic<std::uint64_t> opened_traces_{0};
    std::atomic<std::uint64_t> rejected_traces_{0};
};

} // namespace fiber::quic

#endif // FIBER_QUIC_QUIC_QLOG_FILE_SINK_H
