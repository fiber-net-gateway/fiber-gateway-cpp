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
        active_counter_->fetch_sub(1, std::memory_order_relaxed);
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

QuicQlogDirectoryFactory::QuicQlogDirectoryFactory(Options options) noexcept : options_(std::move(options)) {}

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
