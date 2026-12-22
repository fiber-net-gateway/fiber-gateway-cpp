#include "TpFile.h"

#include <atomic>
#include <cerrno>
#include <climits>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <new>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

#ifdef __linux__
#include <sys/syscall.h>
#if __has_include(<linux/openat2.h>)
#include <linux/openat2.h>
#define FIBER_HAS_LINUX_OPENAT2 1
#endif
#endif

#include <fiber/common/Assert.h>

namespace fiber::lite_nginx::static_file {

namespace {

enum class OpStatus : std::uint8_t {
    Running,
    ResumeQueued,
    Resumed,
    Canceled,
};

enum class PathNormStatus : std::uint8_t {
    Ok,
    Empty,
    Invalid,
    TooLong,
};

#ifdef O_PATH
constexpr int kOpenDirSearchFlags = O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
#else
constexpr int kOpenDirSearchFlags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK;
#endif

PathNormStatus normalize_relative_path(std::string_view input, char *out_buf, std::size_t out_cap,
                                       std::size_t &out_len) noexcept {
    out_len = 0;
    if (input.contains('\0')) {
        return PathNormStatus::Invalid;
    }

    const bool trailing_slash = !input.empty() && input.back() == '/';
    bool last_seg_was_dot = false;
    bool too_long = false;

    std::size_t pos = 0;
    while (pos < input.size()) {
        while (pos < input.size() && input[pos] == '/') {
            ++pos;
        }
        if (pos >= input.size()) {
            break;
        }
        const std::size_t slash = input.find('/', pos);
        const std::size_t end = slash == std::string_view::npos ? input.size() : slash;
        const std::string_view seg = input.substr(pos, end - pos);
        pos = end;

        if (seg == ".") {
            last_seg_was_dot = true;
            continue;
        }
        if (seg == "..") {
            return PathNormStatus::Invalid;
        }
        last_seg_was_dot = false;

        if (too_long) {
            // Keep scanning remaining segments so a trailing ".." still returns Invalid (403).
            continue;
        }
        const std::size_t sep = out_len > 0 ? 1 : 0;
        if (seg.size() > out_cap || out_len + sep + seg.size() >= out_cap) {
            too_long = true;
            continue;
        }
        if (sep != 0) {
            out_buf[out_len++] = '/';
        }
        std::memcpy(out_buf + out_len, seg.data(), seg.size());
        out_len += seg.size();
    }

    if (too_long) {
        out_len = 0;
        return PathNormStatus::TooLong;
    }
    if (out_len == 0 || trailing_slash || last_seg_was_dot) {
        out_len = 0;
        return PathNormStatus::Empty;
    }
    out_buf[out_len] = '\0';
    return PathNormStatus::Ok;
}

void extract_lower_extension(std::string_view file_path, MatchedExtension &out) noexcept {
    out.length = 0;
    const std::size_t slash = file_path.rfind('/');
    const std::string_view base = slash == std::string_view::npos ? file_path : file_path.substr(slash + 1);
    const std::size_t dot = base.rfind('.');
    if (dot == std::string_view::npos || dot == 0 || dot + 1 >= base.size()) {
        return;
    }
    const std::string_view raw_ext = base.substr(dot + 1);
    if (raw_ext.empty() || raw_ext.size() > config::kMaxMimeExtensionLength) {
        return;
    }
    for (std::size_t i = 0; i < raw_ext.size(); ++i) {
        char ch = raw_ext[i];
        if (ch >= 'A' && ch <= 'Z') {
            ch = static_cast<char>(ch - 'A' + 'a');
        }
        out.data[i] = ch;
    }
    out.length = static_cast<std::uint8_t>(raw_ext.size());
}

FileMeta stat_to_meta(const struct stat &st) noexcept {
    FileMeta meta;
    meta.size = st.st_size > 0 ? static_cast<std::uint64_t>(st.st_size) : 0;
    meta.mtime_sec = static_cast<std::int64_t>(st.st_mtim.tv_sec);
    meta.mtime_nsec = static_cast<std::int64_t>(st.st_mtim.tv_nsec);
    meta.inode = static_cast<std::uint64_t>(st.st_ino);
    return meta;
}

#if defined(FIBER_HAS_LINUX_OPENAT2) && defined(SYS_openat2)
enum class Openat2Support : std::uint8_t {
    Unknown,
    Supported,
    Unsupported,
};

bool is_openat2_supported(int root_fd) noexcept {
    static std::atomic<Openat2Support> support{Openat2Support::Unknown};
    const Openat2Support cur = support.load(std::memory_order_acquire);
    if (cur != Openat2Support::Unknown) {
        return cur == Openat2Support::Supported;
    }
    struct open_how how{};
#ifdef O_PATH
    how.flags = O_PATH | O_DIRECTORY | O_CLOEXEC;
#else
    how.flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC;
#endif
    how.resolve = RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS;
    const long fd = ::syscall(SYS_openat2, root_fd, ".", &how, sizeof(how));
    if (fd >= 0) {
        ::close(static_cast<int>(fd));
        support.store(Openat2Support::Supported, std::memory_order_release);
        return true;
    }
    if (errno == ENOSYS || errno == EPERM) {
        support.store(Openat2Support::Unsupported, std::memory_order_release);
        return false;
    }
    // Transient errors (e.g. EMFILE) do not permanently disable openat2.
    return false;
}
#endif

int open_beneath_fallback(int root_fd, std::string_view rel_path, bool dir_only) noexcept {
    int cur_fd = root_fd;
    bool own_cur = false;
    std::size_t pos = 0;

    while (pos < rel_path.size()) {
        const std::size_t slash = rel_path.find('/', pos);
        const bool is_last = (slash == std::string_view::npos);
        const std::string_view seg = is_last ? rel_path.substr(pos) : rel_path.substr(pos, slash - pos);
        if (seg.size() > NAME_MAX) {
            if (own_cur) {
                ::close(cur_fd);
            }
            errno = ENAMETOOLONG;
            return -1;
        }
        char seg_buf[NAME_MAX + 1];
        std::memcpy(seg_buf, seg.data(), seg.size());
        seg_buf[seg.size()] = '\0';

        int next_fd = -1;
        if (is_last && !dir_only) {
            next_fd = ::openat(cur_fd, seg_buf, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
        } else {
            next_fd = ::openat(cur_fd, seg_buf, kOpenDirSearchFlags);
        }
        const int saved_errno = errno;
        if (own_cur) {
            ::close(cur_fd);
        }
        if (next_fd < 0) {
            errno = saved_errno;
            return -1;
        }
        if (is_last) {
            return next_fd;
        }
        cur_fd = next_fd;
        own_cur = true;
        pos = slash + 1;
    }

    errno = ENOENT;
    return -1;
}

int open_beneath_fd(int root_fd, const char *rel_path, std::size_t rel_len) noexcept {
#if defined(FIBER_HAS_LINUX_OPENAT2) && defined(SYS_openat2)
    if (is_openat2_supported(root_fd)) {
        struct open_how how{};
        how.flags = O_RDONLY | O_CLOEXEC | O_NONBLOCK;
        how.resolve = RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS;
        const long fd = ::syscall(SYS_openat2, root_fd, rel_path, &how, sizeof(how));
        return fd >= 0 ? static_cast<int>(fd) : -1;
    }
#endif
    return open_beneath_fallback(root_fd, {rel_path, rel_len}, false);
}

bool is_beneath_directory(int root_fd, const char *rel_path, std::size_t rel_len) noexcept {
#if defined(FIBER_HAS_LINUX_OPENAT2) && defined(SYS_openat2)
    if (is_openat2_supported(root_fd)) {
        struct open_how how{};
#ifdef O_PATH
        how.flags = O_PATH | O_DIRECTORY | O_CLOEXEC;
#else
        how.flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NONBLOCK;
#endif
        how.resolve = RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS;
        const long fd = ::syscall(SYS_openat2, root_fd, rel_path, &how, sizeof(how));
        if (fd >= 0) {
            ::close(static_cast<int>(fd));
            return true;
        }
        return false;
    }
#endif
    const int fd = open_beneath_fallback(root_fd, {rel_path, rel_len}, true);
    if (fd >= 0) {
        ::close(fd);
        return true;
    }
    return false;
}

void cancel_status(std::atomic<OpStatus> &status) noexcept {
    OpStatus current = status.load(std::memory_order_acquire);
    for (;;) {
        switch (current) {
            case OpStatus::Running:
            case OpStatus::ResumeQueued:
                if (status.compare_exchange_weak(current, OpStatus::Canceled, std::memory_order_acq_rel,
                                                 std::memory_order_acquire)) {
                    return;
                }
                break;
            case OpStatus::Canceled:
                return;
            case OpStatus::Resumed:
                FIBER_PANIC("cannot cancel a resumed TpFile operation");
        }
    }
}

} // namespace

StaticCandidateBatch::StaticCandidateBatch(StaticCandidateBatch &&other) noexcept :
    inline_len_(std::exchange(other.inline_len_, 0)), heap_data_(std::exchange(other.heap_data_, nullptr)),
    heap_data_size_(std::exchange(other.heap_data_size_, 0)), heap_data_cap_(std::exchange(other.heap_data_cap_, 0)),
    heap_entries_(std::exchange(other.heap_entries_, nullptr)),
    heap_entries_cap_(std::exchange(other.heap_entries_cap_, 0)), count_(std::exchange(other.count_, 0)) {
    if (heap_data_ == nullptr && inline_len_ > 0) {
        std::memcpy(inline_data_.data(), other.inline_data_.data(), inline_len_);
    }
    if (heap_entries_ == nullptr && count_ > 0) {
        std::memcpy(inline_entries_.data(), other.inline_entries_.data(), count_ * sizeof(Entry));
    }
}

StaticCandidateBatch &StaticCandidateBatch::operator=(StaticCandidateBatch &&other) noexcept {
    if (this == &other) {
        return *this;
    }
    delete[] heap_data_;
    delete[] heap_entries_;
    inline_len_ = std::exchange(other.inline_len_, 0);
    heap_data_ = std::exchange(other.heap_data_, nullptr);
    heap_data_size_ = std::exchange(other.heap_data_size_, 0);
    heap_data_cap_ = std::exchange(other.heap_data_cap_, 0);
    heap_entries_ = std::exchange(other.heap_entries_, nullptr);
    heap_entries_cap_ = std::exchange(other.heap_entries_cap_, 0);
    count_ = std::exchange(other.count_, 0);
    if (heap_data_ == nullptr && inline_len_ > 0) {
        std::memcpy(inline_data_.data(), other.inline_data_.data(), inline_len_);
    }
    if (heap_entries_ == nullptr && count_ > 0) {
        std::memcpy(inline_entries_.data(), other.inline_entries_.data(), count_ * sizeof(Entry));
    }
    return *this;
}

StaticCandidateBatch::~StaticCandidateBatch() noexcept {
    delete[] heap_data_;
    delete[] heap_entries_;
}

void StaticCandidateBatch::clear() noexcept {
    inline_len_ = 0;
    heap_data_size_ = 0;
    count_ = 0;
}

bool StaticCandidateBatch::ensure_data_capacity(std::size_t needed) noexcept {
    if (heap_data_ == nullptr) {
        if (needed <= kInlineDataCapacity) {
            return true;
        }
        std::size_t new_cap = kInlineDataCapacity * 2;
        while (new_cap < needed) {
            if (new_cap > std::numeric_limits<std::size_t>::max() / 2) {
                new_cap = needed;
                break;
            }
            new_cap *= 2;
        }
        auto *buf = new (std::nothrow) char[new_cap];
        if (buf == nullptr) {
            return false;
        }
        if (inline_len_ > 0) {
            std::memcpy(buf, inline_data_.data(), inline_len_);
        }
        heap_data_ = buf;
        heap_data_size_ = inline_len_;
        heap_data_cap_ = new_cap;
        inline_len_ = 0;
        return true;
    }

    if (needed <= heap_data_cap_) {
        return true;
    }
    std::size_t new_cap = heap_data_cap_ > 0 ? heap_data_cap_ : kInlineDataCapacity * 2;
    while (new_cap < needed) {
        if (new_cap > std::numeric_limits<std::size_t>::max() / 2) {
            new_cap = needed;
            break;
        }
        new_cap *= 2;
    }
    auto *buf = new (std::nothrow) char[new_cap];
    if (buf == nullptr) {
        return false;
    }
    if (heap_data_size_ > 0) {
        std::memcpy(buf, heap_data_, heap_data_size_);
    }
    delete[] heap_data_;
    heap_data_ = buf;
    heap_data_cap_ = new_cap;
    return true;
}

bool StaticCandidateBatch::ensure_entry_capacity(std::size_t needed) noexcept {
    if (heap_entries_ == nullptr) {
        if (needed <= kInlineMaxEntries) {
            return true;
        }
        std::size_t new_cap = kInlineMaxEntries * 2;
        while (new_cap < needed) {
            if (new_cap > std::numeric_limits<std::size_t>::max() / 2) {
                new_cap = needed;
                break;
            }
            new_cap *= 2;
        }
        auto *entries = new (std::nothrow) Entry[new_cap];
        if (entries == nullptr) {
            return false;
        }
        if (count_ > 0) {
            std::memcpy(entries, inline_entries_.data(), count_ * sizeof(Entry));
        }
        heap_entries_ = entries;
        heap_entries_cap_ = new_cap;
        return true;
    }

    if (needed <= heap_entries_cap_) {
        return true;
    }
    std::size_t new_cap = heap_entries_cap_ > 0 ? heap_entries_cap_ : kInlineMaxEntries * 2;
    while (new_cap < needed) {
        if (new_cap > std::numeric_limits<std::size_t>::max() / 2) {
            new_cap = needed;
            break;
        }
        new_cap *= 2;
    }
    auto *entries = new (std::nothrow) Entry[new_cap];
    if (entries == nullptr) {
        return false;
    }
    if (count_ > 0) {
        std::memcpy(entries, heap_entries_, count_ * sizeof(Entry));
    }
    delete[] heap_entries_;
    heap_entries_ = entries;
    heap_entries_cap_ = new_cap;
    return true;
}

bool StaticCandidateBatch::push_back(std::string_view candidate) noexcept {
    const std::size_t current_size = heap_data_ != nullptr ? heap_data_size_ : inline_len_;
    if (candidate.size() > std::numeric_limits<std::uint32_t>::max() ||
        current_size > std::numeric_limits<std::uint32_t>::max() - candidate.size() ||
        count_ == std::numeric_limits<std::size_t>::max()) {
        return false;
    }

    if (!ensure_data_capacity(current_size + candidate.size()) || !ensure_entry_capacity(count_ + 1)) {
        return false;
    }

    const Entry entry{
            .offset = static_cast<std::uint32_t>(current_size),
            .length = static_cast<std::uint32_t>(candidate.size()),
    };

    if (heap_data_ != nullptr) {
        if (!candidate.empty()) {
            std::memcpy(heap_data_ + heap_data_size_, candidate.data(), candidate.size());
            heap_data_size_ += candidate.size();
        }
    } else if (!candidate.empty()) {
        std::memcpy(inline_data_.data() + inline_len_, candidate.data(), candidate.size());
        inline_len_ += candidate.size();
    }

    if (heap_entries_ != nullptr) {
        heap_entries_[count_] = entry;
    } else {
        inline_entries_[count_] = entry;
    }
    ++count_;
    return true;
}

std::string_view StaticCandidateBatch::at(std::size_t index) const noexcept {
    FIBER_ASSERT(index < count_);
    const Entry entry = heap_entries_ != nullptr ? heap_entries_[index] : inline_entries_[index];
    return {data_ptr() + entry.offset, entry.length};
}

struct TpFile::ReadOp : FileThreadPool::Task {
    fiber::event::EventLoop::NotifyEntry notify{};
    FileThreadPool *pool = nullptr;
    fiber::event::EventLoop *caller_loop = nullptr;
    ReadAwaiter *awaiter = nullptr;
    std::coroutine_handle<> continuation{};
    SharedFile *handle = nullptr;
    std::uint64_t offset = 0;
    std::size_t size = 0;
    fiber::mem::IoBuf reuse_buf{};
    std::atomic<OpStatus> status{OpStatus::Running};
    fiber::common::IoErr err = fiber::common::IoErr::None;
    fiber::mem::IoBuf result_buf{};

    void reset(FileThreadPool &p, fiber::event::EventLoop &loop, ReadAwaiter &w, std::coroutine_handle<> cont,
               SharedFile *file_handle, std::uint64_t read_offset, std::size_t read_size,
               fiber::mem::IoBuf reuse) noexcept {
        run = &ReadOp::run_worker;
        next = nullptr;
        pool = &p;
        caller_loop = &loop;
        awaiter = &w;
        continuation = cont;
        handle = file_handle;
        offset = read_offset;
        size = read_size;
        reuse_buf = std::move(reuse);
        status.store(OpStatus::Running, std::memory_order_relaxed);
        err = fiber::common::IoErr::None;
        result_buf = fiber::mem::IoBuf{};
    }

    void request_cancel() noexcept { cancel_status(status); }
    void finish_canceled() noexcept;
    static void run_worker(FileThreadPool::Task *base) noexcept;
    static void on_notify(ReadOp *op) noexcept;
};

struct TpFile::SharedFile {
    std::atomic<std::uint32_t> refs{1};
    int fd = -1;
    std::atomic<bool> in_flight{false};
    // Embedded single-slot ReadOp; guarded exclusively by `in_flight` so
    // streaming multi-chunk reads perform zero ReadOp heap allocations.
    ReadOp read_op{};

    explicit SharedFile(int open_fd) noexcept : fd(open_fd) {}

    void retain() noexcept { refs.fetch_add(1, std::memory_order_relaxed); }

    void release() noexcept {
        if (refs.fetch_sub(1, std::memory_order_acq_rel) == 1) {
            if (fd >= 0) {
                ::close(fd);
                fd = -1;
            }
            delete this;
        }
    }
};

void TpFile::ReadOp::finish_canceled() noexcept {
    result_buf = fiber::mem::IoBuf{};
    reuse_buf = fiber::mem::IoBuf{};
    SharedFile *file_handle = std::exchange(handle, nullptr);
    FileThreadPool *owner_pool = pool;
    file_handle->in_flight.store(false, std::memory_order_release);
    file_handle->release();
    owner_pool->finish_op();
}

void TpFile::ReadOp::run_worker(FileThreadPool::Task *base) noexcept {
    auto *op = static_cast<ReadOp *>(base);
    if (op->status.load(std::memory_order_acquire) == OpStatus::Canceled) {
        op->finish_canceled();
        return;
    }

    constexpr auto kMaxOff = static_cast<std::uint64_t>(std::numeric_limits<off_t>::max());
    if (op->offset > kMaxOff) {
        op->reuse_buf = fiber::mem::IoBuf{};
        op->err = fiber::common::IoErr::Invalid;
    } else {
        fiber::mem::IoBuf buf = std::move(op->reuse_buf);
        if (buf && buf.unique() && buf.capacity() >= op->size) {
            buf.reset();
        } else {
            buf = fiber::mem::IoBuf::allocate(op->size);
        }

        if (!buf) {
            op->err = fiber::common::IoErr::NoMem;
        } else {
            std::size_t total = 0;
            while (total < op->size) {
                if (op->status.load(std::memory_order_acquire) == OpStatus::Canceled) {
                    buf = fiber::mem::IoBuf{};
                    op->finish_canceled();
                    return;
                }
                if (static_cast<std::uint64_t>(total) > kMaxOff - op->offset) {
                    op->err = fiber::common::IoErr::Invalid;
                    buf = fiber::mem::IoBuf{};
                    break;
                }
                const ssize_t n = ::pread(op->handle->fd, buf.writable_data() + total, op->size - total,
                                          static_cast<off_t>(op->offset + total));
                if (n > 0) {
                    total += static_cast<std::size_t>(n);
                    continue;
                }
                if (n == 0) {
                    break;
                }
                if (errno == EINTR) {
                    continue;
                }
                op->err = fiber::common::io_err_from_errno(errno);
                buf = fiber::mem::IoBuf{};
                break;
            }
            if (op->err == fiber::common::IoErr::None) {
                buf.commit(total);
                op->result_buf = std::move(buf);
            }
        }
    }

    OpStatus expected = OpStatus::Running;
    if (op->status.compare_exchange_strong(expected, OpStatus::ResumeQueued, std::memory_order_acq_rel,
                                           std::memory_order_acquire)) {
        op->caller_loop->post<ReadOp, &ReadOp::notify, &ReadOp::on_notify>(*op);
        return;
    }

    FIBER_ASSERT(expected == OpStatus::Canceled);
    op->finish_canceled();
}

void TpFile::ReadOp::on_notify(ReadOp *op) noexcept {
    FIBER_ASSERT(op != nullptr);
    FIBER_ASSERT(op->caller_loop->in_loop());

    OpStatus expected = OpStatus::ResumeQueued;
    if (op->status.compare_exchange_strong(expected, OpStatus::Resumed, std::memory_order_acq_rel,
                                           std::memory_order_acquire)) {
        ReadAwaiter *w = op->awaiter;
        auto cont = std::exchange(op->continuation, {});
        fiber::mem::IoBuf buf = std::move(op->result_buf);
        op->reuse_buf = fiber::mem::IoBuf{};
        const fiber::common::IoErr err = op->err;
        SharedFile *file_handle = std::exchange(op->handle, nullptr);
        FileThreadPool *owner_pool = op->pool;
        w->deliver_result(err, std::move(buf));
        file_handle->in_flight.store(false, std::memory_order_release);
        file_handle->release();
        FIBER_ASSERT(cont);
        cont.resume();
        owner_pool->finish_op();
        return;
    }

    FIBER_ASSERT(expected == OpStatus::Canceled);
    op->finish_canceled();
}

fiber::common::IoResult<std::shared_ptr<const RootDirHandle>> RootDirHandle::open(const std::string &path) noexcept {
    if (path.empty()) {
        return std::unexpected(fiber::common::IoErr::Invalid);
    }
    const int fd = ::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) {
        return std::unexpected(fiber::common::io_err_from_errno(errno));
    }
    auto *raw = new (std::nothrow) RootDirHandle(fd);
    if (raw == nullptr) {
        ::close(fd);
        return std::unexpected(fiber::common::IoErr::NoMem);
    }
    return std::shared_ptr<const RootDirHandle>(raw);
}

RootDirHandle::~RootDirHandle() {
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
}

struct TpFile::OpenOp : FileThreadPool::Task {
    fiber::event::EventLoop::NotifyEntry notify{};
    FileThreadPool *pool = nullptr;
    fiber::event::EventLoop *caller_loop = nullptr;
    OpenAwaiter *awaiter = nullptr;
    std::coroutine_handle<> continuation{};
    std::string path;
    std::atomic<OpStatus> status{OpStatus::Running};
    fiber::common::IoErr err = fiber::common::IoErr::None;
    SharedFile *result_handle = nullptr;
    FileMeta result_meta{};

    OpenOp(FileThreadPool &p, fiber::event::EventLoop &loop, OpenAwaiter &w, std::coroutine_handle<> cont,
           std::string open_path) noexcept :
        pool(&p), caller_loop(&loop), awaiter(&w), continuation(cont), path(std::move(open_path)) {
        run = &OpenOp::run_worker;
    }

    void request_cancel() noexcept { cancel_status(status); }

    void destroy_and_finish() noexcept {
        if (result_handle != nullptr) {
            result_handle->release();
            result_handle = nullptr;
        }
        FileThreadPool *owner_pool = pool;
        delete this;
        owner_pool->finish_op();
    }

    static void run_worker(FileThreadPool::Task *base) noexcept {
        auto *op = static_cast<OpenOp *>(base);
        if (op->status.load(std::memory_order_acquire) == OpStatus::Canceled) {
            op->destroy_and_finish();
            return;
        }

        const int fd = ::open(op->path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        if (fd < 0) {
            op->err = fiber::common::io_err_from_errno(errno);
        } else {
            struct stat st{};
            if (::fstat(fd, &st) != 0) {
                op->err = fiber::common::io_err_from_errno(errno);
                ::close(fd);
            } else if (!S_ISREG(st.st_mode)) {
                op->err = fiber::common::IoErr::Invalid;
                ::close(fd);
            } else {
                auto *shared = new (std::nothrow) SharedFile(fd);
                if (shared == nullptr) {
                    ::close(fd);
                    op->err = fiber::common::IoErr::NoMem;
                } else {
                    op->result_handle = shared;
                    op->result_meta = stat_to_meta(st);
                    op->err = fiber::common::IoErr::None;
                }
            }
        }

        OpStatus expected = OpStatus::Running;
        if (op->status.compare_exchange_strong(expected, OpStatus::ResumeQueued, std::memory_order_acq_rel,
                                               std::memory_order_acquire)) {
            op->caller_loop->post<OpenOp, &OpenOp::notify, &OpenOp::on_notify>(*op);
            return;
        }

        FIBER_ASSERT(expected == OpStatus::Canceled);
        op->destroy_and_finish();
    }

    static void on_notify(OpenOp *op) noexcept {
        FIBER_ASSERT(op != nullptr);
        FIBER_ASSERT(op->caller_loop->in_loop());

        OpStatus expected = OpStatus::ResumeQueued;
        if (op->status.compare_exchange_strong(expected, OpStatus::Resumed, std::memory_order_acq_rel,
                                               std::memory_order_acquire)) {
            OpenAwaiter *w = op->awaiter;
            auto cont = std::exchange(op->continuation, {});
            SharedFile *file_handle = std::exchange(op->result_handle, nullptr);
            const FileMeta meta = op->result_meta;
            const fiber::common::IoErr err = op->err;
            w->deliver_result(err, file_handle, meta);
            FileThreadPool *owner_pool = op->pool;
            delete op;
            FIBER_ASSERT(cont);
            cont.resume();
            owner_pool->finish_op();
            return;
        }

        FIBER_ASSERT(expected == OpStatus::Canceled);
        op->destroy_and_finish();
    }
};

struct TpFile::OpenBeneathOp : FileThreadPool::Task {
    fiber::event::EventLoop::NotifyEntry notify{};
    FileThreadPool *pool = nullptr;
    fiber::event::EventLoop *caller_loop = nullptr;
    OpenBeneathAwaiter *awaiter = nullptr;
    std::coroutine_handle<> continuation{};
    std::shared_ptr<const RootDirHandle> root_dir;
    StaticCandidateBatch candidates;
    std::atomic<OpStatus> status{OpStatus::Running};
    StaticOpenStatus open_status = StaticOpenStatus::NotFound;
    SharedFile *result_handle = nullptr;
    FileMeta result_meta{};
    std::size_t matched_index = 0;
    MatchedExtension matched_ext{};
    fiber::common::IoErr err = fiber::common::IoErr::None;

    OpenBeneathOp(FileThreadPool &p, fiber::event::EventLoop &loop, OpenBeneathAwaiter &w, std::coroutine_handle<> cont,
                  std::shared_ptr<const RootDirHandle> dir, StaticCandidateBatch cands) noexcept :
        pool(&p), caller_loop(&loop), awaiter(&w), continuation(cont), root_dir(std::move(dir)),
        candidates(std::move(cands)) {
        run = &OpenBeneathOp::run_worker;
    }

    void request_cancel() noexcept { cancel_status(status); }

    void destroy_and_finish() noexcept {
        if (result_handle != nullptr) {
            result_handle->release();
            result_handle = nullptr;
        }
        FileThreadPool *owner_pool = pool;
        delete this;
        owner_pool->finish_op();
    }

    static void run_worker(FileThreadPool::Task *base) noexcept {
        auto *op = static_cast<OpenBeneathOp *>(base);
        if (op->status.load(std::memory_order_acquire) == OpStatus::Canceled) {
            op->destroy_and_finish();
            return;
        }

        op->open_status = StaticOpenStatus::NotFound;
        op->err = fiber::common::IoErr::None;
        char norm_buf[PATH_MAX];

        for (std::size_t i = 0; i < op->candidates.size(); ++i) {
            if (op->status.load(std::memory_order_acquire) == OpStatus::Canceled) {
                op->destroy_and_finish();
                return;
            }
            std::size_t norm_len = 0;
            const PathNormStatus norm =
                    normalize_relative_path(op->candidates.at(i), norm_buf, sizeof(norm_buf), norm_len);
            if (norm == PathNormStatus::Invalid) {
                op->open_status = StaticOpenStatus::Forbidden;
                op->err = fiber::common::IoErr::Permission;
                break;
            }
            if (norm == PathNormStatus::Empty || norm == PathNormStatus::TooLong) {
                continue;
            }

            const int fd = open_beneath_fd(op->root_dir->fd(), norm_buf, norm_len);
            if (fd < 0) {
                const int err_no = errno;
                if (err_no == ENOENT || err_no == ENOTDIR || err_no == EISDIR || err_no == ENAMETOOLONG) {
                    continue;
                }
                if (err_no == EACCES && is_beneath_directory(op->root_dir->fd(), norm_buf, norm_len)) {
                    // Execute-only (0111) directory: advance to fallback candidates (e.g. index.html).
                    continue;
                }
                if (err_no == EXDEV || err_no == ELOOP || err_no == EACCES || err_no == EPERM || err_no == ENXIO) {
                    op->open_status = StaticOpenStatus::Forbidden;
                    op->err = fiber::common::io_err_from_errno(err_no);
                    break;
                }
                op->open_status = StaticOpenStatus::IoError;
                op->err = fiber::common::io_err_from_errno(err_no);
                break;
            }

            struct stat st{};
            if (::fstat(fd, &st) != 0) {
                op->open_status = StaticOpenStatus::IoError;
                op->err = fiber::common::io_err_from_errno(errno);
                ::close(fd);
                break;
            }
            if (S_ISDIR(st.st_mode)) {
                ::close(fd);
                continue;
            }
            if (!S_ISREG(st.st_mode)) {
                ::close(fd);
                op->open_status = StaticOpenStatus::Forbidden;
                op->err = fiber::common::IoErr::Permission;
                break;
            }

            auto *shared = new (std::nothrow) SharedFile(fd);
            if (shared == nullptr) {
                ::close(fd);
                op->open_status = StaticOpenStatus::IoError;
                op->err = fiber::common::IoErr::NoMem;
                break;
            }
            op->open_status = StaticOpenStatus::Found;
            op->result_handle = shared;
            op->result_meta = stat_to_meta(st);
            op->matched_index = i;
            extract_lower_extension({norm_buf, norm_len}, op->matched_ext);
            op->err = fiber::common::IoErr::None;
            break;
        }

        OpStatus expected = OpStatus::Running;
        if (op->status.compare_exchange_strong(expected, OpStatus::ResumeQueued, std::memory_order_acq_rel,
                                               std::memory_order_acquire)) {
            op->caller_loop->post<OpenBeneathOp, &OpenBeneathOp::notify, &OpenBeneathOp::on_notify>(*op);
            return;
        }

        FIBER_ASSERT(expected == OpStatus::Canceled);
        op->destroy_and_finish();
    }

    static void on_notify(OpenBeneathOp *op) noexcept {
        FIBER_ASSERT(op != nullptr);
        FIBER_ASSERT(op->caller_loop->in_loop());

        OpStatus expected = OpStatus::ResumeQueued;
        if (op->status.compare_exchange_strong(expected, OpStatus::Resumed, std::memory_order_acq_rel,
                                               std::memory_order_acquire)) {
            OpenBeneathAwaiter *w = op->awaiter;
            auto cont = std::exchange(op->continuation, {});
            SharedFile *file_handle = std::exchange(op->result_handle, nullptr);
            const StaticOpenStatus st = op->open_status;
            const FileMeta meta = op->result_meta;
            const std::size_t idx = op->matched_index;
            const MatchedExtension ext = op->matched_ext;
            const fiber::common::IoErr err = op->err;
            w->deliver_result(st, file_handle, meta, idx, ext, err);
            FileThreadPool *owner_pool = op->pool;
            delete op;
            FIBER_ASSERT(cont);
            cont.resume();
            owner_pool->finish_op();
            return;
        }

        FIBER_ASSERT(expected == OpStatus::Canceled);
        op->destroy_and_finish();
    }
};

TpFile::TpFile(FileThreadPool &pool, SharedFile *handle, FileMeta meta) noexcept :
    pool_(&pool), handle_(handle), meta_(meta) {}

TpFile::TpFile(TpFile &&other) noexcept :
    pool_(std::exchange(other.pool_, nullptr)), handle_(std::exchange(other.handle_, nullptr)), meta_(other.meta_),
    offset_(std::exchange(other.offset_, 0)) {}

TpFile &TpFile::operator=(TpFile &&other) noexcept {
    if (this == &other) {
        return *this;
    }
    close();
    pool_ = std::exchange(other.pool_, nullptr);
    handle_ = std::exchange(other.handle_, nullptr);
    meta_ = other.meta_;
    offset_ = std::exchange(other.offset_, 0);
    return *this;
}

TpFile::~TpFile() { close(); }

void TpFile::close() noexcept {
    if (handle_ != nullptr) {
        handle_->release();
        handle_ = nullptr;
    }
    pool_ = nullptr;
    meta_ = {};
    offset_ = 0;
}

TpFile::OpenAwaiter TpFile::open(FileThreadPool &pool, std::string path) noexcept { return {pool, std::move(path)}; }

TpFile::OpenBeneathAwaiter TpFile::open_first_beneath(FileThreadPool &pool,
                                                      std::shared_ptr<const RootDirHandle> root_dir,
                                                      StaticCandidateBatch candidates) noexcept {
    return {pool, std::move(root_dir), std::move(candidates)};
}

TpFile::OpenBeneathAwaiter TpFile::open_first_beneath(FileThreadPool &pool,
                                                      std::shared_ptr<const RootDirHandle> root_dir,
                                                      std::span<const std::string_view> candidates) noexcept {
    StaticCandidateBatch batch;
    bool pack_failed = false;
    for (std::string_view candidate: candidates) {
        if (!batch.push_back(candidate)) {
            pack_failed = true;
            break;
        }
    }
    return {pool, std::move(root_dir), std::move(batch), pack_failed};
}

TpFile::OpenBeneathAwaiter TpFile::open_first_beneath(FileThreadPool &pool,
                                                      std::shared_ptr<const RootDirHandle> root_dir,
                                                      const std::vector<std::string> &candidates) noexcept {
    StaticCandidateBatch batch;
    bool pack_failed = false;
    for (const std::string &candidate: candidates) {
        if (!batch.push_back(candidate)) {
            pack_failed = true;
            break;
        }
    }
    return {pool, std::move(root_dir), std::move(batch), pack_failed};
}

TpFile::ReadAwaiter TpFile::read(std::size_t size, fiber::mem::IoBuf reuse_buf) noexcept {
    return {*this, size, std::move(reuse_buf)};
}

TpFile::OpenAwaiter::OpenAwaiter(FileThreadPool &pool, std::string path) noexcept :
    pool_(&pool), path_(std::move(path)) {}

TpFile::OpenAwaiter::~OpenAwaiter() noexcept {
    if (op_ != nullptr) {
        op_->request_cancel();
        op_ = nullptr;
    }
    if (result_handle_ != nullptr) {
        result_handle_->release();
        result_handle_ = nullptr;
    }
}

bool TpFile::OpenAwaiter::await_ready() noexcept {
    if (path_.empty()) {
        err_ = fiber::common::IoErr::Invalid;
        completed_ = true;
        return true;
    }
    return false;
}

bool TpFile::OpenAwaiter::await_suspend(std::coroutine_handle<> handle) noexcept {
    auto *loop = fiber::event::EventLoop::current_or_null();
    FIBER_ASSERT(loop != nullptr);
    FIBER_ASSERT(loop->in_loop());

    op_ = new (std::nothrow) OpenOp(*pool_, *loop, *this, handle, std::move(path_));
    if (op_ == nullptr) {
        err_ = fiber::common::IoErr::NoMem;
        completed_ = true;
        return false;
    }
    if (!pool_->try_submit(*op_)) {
        delete op_;
        op_ = nullptr;
        err_ = fiber::common::IoErr::Canceled;
        completed_ = true;
        return false;
    }
    return true;
}

fiber::common::IoResult<TpFile> TpFile::OpenAwaiter::await_resume() noexcept {
    if (err_ != fiber::common::IoErr::None) {
        return std::unexpected(err_);
    }
    FIBER_ASSERT(result_handle_ != nullptr);
    SharedFile *handle = std::exchange(result_handle_, nullptr);
    return TpFile(*pool_, handle, result_meta_);
}

void TpFile::OpenAwaiter::deliver_result(fiber::common::IoErr err, TpFile::SharedFile *file_handle,
                                         FileMeta meta) noexcept {
    op_ = nullptr;
    err_ = err;
    result_handle_ = file_handle;
    result_meta_ = meta;
    completed_ = true;
}

TpFile::OpenBeneathAwaiter::OpenBeneathAwaiter(FileThreadPool &pool, std::shared_ptr<const RootDirHandle> root_dir,
                                               StaticCandidateBatch candidates, bool pack_failed) noexcept :
    pool_(&pool), root_dir_(std::move(root_dir)), candidates_(std::move(candidates)), pack_failed_(pack_failed) {}

TpFile::OpenBeneathAwaiter::~OpenBeneathAwaiter() noexcept {
    if (op_ != nullptr) {
        op_->request_cancel();
        op_ = nullptr;
    }
    if (result_handle_ != nullptr) {
        result_handle_->release();
        result_handle_ = nullptr;
    }
}

bool TpFile::OpenBeneathAwaiter::await_ready() noexcept {
    if (pack_failed_) {
        status_ = StaticOpenStatus::IoError;
        err_ = fiber::common::IoErr::NoMem;
        completed_ = true;
        return true;
    }
    if (!root_dir_ || root_dir_->fd() < 0) {
        status_ = StaticOpenStatus::IoError;
        err_ = fiber::common::IoErr::Invalid;
        completed_ = true;
        return true;
    }
    if (candidates_.empty()) {
        status_ = StaticOpenStatus::NotFound;
        completed_ = true;
        return true;
    }
    return false;
}

bool TpFile::OpenBeneathAwaiter::await_suspend(std::coroutine_handle<> handle) noexcept {
    auto *loop = fiber::event::EventLoop::current_or_null();
    FIBER_ASSERT(loop != nullptr);
    FIBER_ASSERT(loop->in_loop());

    op_ = new (std::nothrow) OpenBeneathOp(*pool_, *loop, *this, handle, std::move(root_dir_), std::move(candidates_));
    if (op_ == nullptr) {
        status_ = StaticOpenStatus::IoError;
        err_ = fiber::common::IoErr::NoMem;
        completed_ = true;
        return false;
    }
    if (!pool_->try_submit(*op_)) {
        delete op_;
        op_ = nullptr;
        status_ = StaticOpenStatus::IoError;
        err_ = fiber::common::IoErr::Canceled;
        completed_ = true;
        return false;
    }
    return true;
}

TpFile::BeneathOpenOutcome TpFile::OpenBeneathAwaiter::await_resume() noexcept {
    BeneathOpenOutcome outcome;
    outcome.status = status_;
    outcome.matched_index = matched_index_;
    outcome.matched_ext = matched_ext_;
    outcome.error = err_;
    if (status_ == StaticOpenStatus::Found) {
        FIBER_ASSERT(result_handle_ != nullptr);
        SharedFile *handle = std::exchange(result_handle_, nullptr);
        outcome.file = TpFile(*pool_, handle, result_meta_);
    }
    return outcome;
}

void TpFile::OpenBeneathAwaiter::deliver_result(StaticOpenStatus status, TpFile::SharedFile *file_handle, FileMeta meta,
                                                std::size_t matched_index, MatchedExtension matched_ext,
                                                fiber::common::IoErr err) noexcept {
    op_ = nullptr;
    status_ = status;
    result_handle_ = file_handle;
    result_meta_ = meta;
    matched_index_ = matched_index;
    matched_ext_ = matched_ext;
    err_ = err;
    completed_ = true;
}

TpFile::ReadAwaiter::ReadAwaiter(TpFile &file, std::size_t size, fiber::mem::IoBuf reuse_buf) noexcept :
    file_(&file), size_(size), reuse_buf_(std::move(reuse_buf)) {}

TpFile::ReadAwaiter::~ReadAwaiter() noexcept {
    if (op_ != nullptr) {
        op_->request_cancel();
        op_ = nullptr;
    }
}

bool TpFile::ReadAwaiter::await_ready() noexcept {
    if (file_ == nullptr || !file_->valid()) {
        err_ = fiber::common::IoErr::Invalid;
        completed_ = true;
        return true;
    }
    if (file_->handle_->in_flight.load(std::memory_order_acquire)) {
        err_ = fiber::common::IoErr::Busy;
        completed_ = true;
        return true;
    }
    if (size_ == 0) {
        completed_ = true;
        return true;
    }
    return false;
}

bool TpFile::ReadAwaiter::await_suspend(std::coroutine_handle<> handle) noexcept {
    auto *loop = fiber::event::EventLoop::current_or_null();
    FIBER_ASSERT(loop != nullptr);
    FIBER_ASSERT(loop->in_loop());

    if (file_->handle_->in_flight.exchange(true, std::memory_order_acq_rel)) {
        err_ = fiber::common::IoErr::Busy;
        completed_ = true;
        return false;
    }

    SharedFile *shared = file_->handle_;
    shared->retain();
    op_ = &shared->read_op;
    op_->reset(*file_->pool_, *loop, *this, handle, shared, file_->offset_, size_, std::move(reuse_buf_));
    if (!file_->pool_->try_submit(*op_)) {
        op_->reuse_buf = fiber::mem::IoBuf{};
        op_->handle = nullptr;
        op_ = nullptr;
        shared->in_flight.store(false, std::memory_order_release);
        shared->release();
        err_ = fiber::common::IoErr::Canceled;
        completed_ = true;
        return false;
    }
    return true;
}

fiber::common::IoResult<fiber::mem::IoBuf> TpFile::ReadAwaiter::await_resume() noexcept {
    if (err_ != fiber::common::IoErr::None) {
        return std::unexpected(err_);
    }
    file_->offset_ += result_buf_.readable();
    return std::move(result_buf_);
}

void TpFile::ReadAwaiter::deliver_result(fiber::common::IoErr err, fiber::mem::IoBuf buf) noexcept {
    op_ = nullptr;
    err_ = err;
    result_buf_ = std::move(buf);
    completed_ = true;
}

} // namespace fiber::lite_nginx::static_file
