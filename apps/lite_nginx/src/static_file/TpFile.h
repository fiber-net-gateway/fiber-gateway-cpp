#ifndef FIBER_LITE_NGINX_STATIC_FILE_TP_FILE_H
#define FIBER_LITE_NGINX_STATIC_FILE_TP_FILE_H

#include <array>
#include <coroutine>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <fiber/common/IoError.h>
#include <fiber/common/NonCopyable.h>
#include <fiber/common/NonMovable.h>
#include <fiber/common/mem/IoBuf.h>
#include <fiber/event/EventLoop.h>

#include "../config/Config.h"
#include "FileThreadPool.h"

namespace fiber::lite_nginx::static_file {

struct FileMeta {
    std::uint64_t size = 0;
    std::int64_t mtime_sec = 0;
    std::int64_t mtime_nsec = 0;
    std::uint64_t inode = 0;
};

struct MatchedExtension {
    std::array<char, config::kMaxMimeExtensionLength> data{};
    std::uint8_t length = 0;

    [[nodiscard]] std::string_view view() const noexcept { return {data.data(), length}; }
};

// Compact candidate list with inline storage for the common case (<= 4 paths,
// <= 256 total bytes) so static_file lookups avoid per-request heap churn.
class StaticCandidateBatch : public fiber::common::NonCopyable {
public:
    static constexpr std::size_t kInlineDataCapacity = 256;
    static constexpr std::size_t kInlineMaxEntries = 4;

    struct Entry {
        std::uint32_t offset = 0;
        std::uint32_t length = 0;
    };

    StaticCandidateBatch() noexcept = default;
    StaticCandidateBatch(StaticCandidateBatch &&other) noexcept;
    StaticCandidateBatch &operator=(StaticCandidateBatch &&other) noexcept;
    ~StaticCandidateBatch() noexcept;

    void clear() noexcept;
    [[nodiscard]] bool push_back(std::string_view candidate) noexcept;

    [[nodiscard]] bool empty() const noexcept { return count_ == 0; }
    [[nodiscard]] std::size_t size() const noexcept { return count_; }
    [[nodiscard]] std::string_view at(std::size_t index) const noexcept;

private:
    [[nodiscard]] bool ensure_data_capacity(std::size_t needed) noexcept;
    [[nodiscard]] bool ensure_entry_capacity(std::size_t needed) noexcept;
    [[nodiscard]] const char *data_ptr() const noexcept {
        return heap_data_ != nullptr ? heap_data_ : inline_data_.data();
    }

    std::array<char, kInlineDataCapacity> inline_data_{};
    std::size_t inline_len_ = 0;
    char *heap_data_ = nullptr;
    std::size_t heap_data_size_ = 0;
    std::size_t heap_data_cap_ = 0;

    std::array<Entry, kInlineMaxEntries> inline_entries_{};
    Entry *heap_entries_ = nullptr;
    std::size_t heap_entries_cap_ = 0;
    std::size_t count_ = 0;
};

class RootDirHandle : public fiber::common::NonCopyable, public fiber::common::NonMovable {
public:
    static fiber::common::IoResult<std::shared_ptr<const RootDirHandle>> open(const std::string &path) noexcept;

    ~RootDirHandle();

    [[nodiscard]] int fd() const noexcept { return fd_; }

private:
    explicit RootDirHandle(int fd) noexcept : fd_(fd) {}

    int fd_ = -1;
};

enum class StaticOpenStatus : std::uint8_t {
    Found,
    NotFound,
    Forbidden,
    IoError,
};

class TpFile : public fiber::common::NonCopyable {
public:
    class OpenAwaiter;
    class OpenBeneathAwaiter;
    class ReadAwaiter;
    struct BeneathOpenOutcome;

    TpFile() noexcept = default;
    TpFile(TpFile &&other) noexcept;
    TpFile &operator=(TpFile &&other) noexcept;
    ~TpFile();

    [[nodiscard]] static OpenAwaiter open(FileThreadPool &pool, std::string path) noexcept;
    [[nodiscard]] static OpenBeneathAwaiter open_first_beneath(FileThreadPool &pool,
                                                               std::shared_ptr<const RootDirHandle> root_dir,
                                                               StaticCandidateBatch candidates) noexcept;
    [[nodiscard]] static OpenBeneathAwaiter open_first_beneath(FileThreadPool &pool,
                                                               std::shared_ptr<const RootDirHandle> root_dir,
                                                               std::span<const std::string_view> candidates) noexcept;
    [[nodiscard]] static OpenBeneathAwaiter open_first_beneath(FileThreadPool &pool,
                                                               std::shared_ptr<const RootDirHandle> root_dir,
                                                               const std::vector<std::string> &candidates) noexcept;

    [[nodiscard]] ReadAwaiter read(std::size_t size, fiber::mem::IoBuf reuse_buf = {}) noexcept;

    void seek(std::uint64_t offset) noexcept { offset_ = offset; }
    void close() noexcept;

    [[nodiscard]] bool valid() const noexcept { return handle_ != nullptr; }
    [[nodiscard]] std::uint64_t size() const noexcept { return meta_.size; }
    [[nodiscard]] std::int64_t mtime_sec() const noexcept { return meta_.mtime_sec; }
    [[nodiscard]] std::int64_t mtime_nsec() const noexcept { return meta_.mtime_nsec; }
    [[nodiscard]] std::uint64_t inode() const noexcept { return meta_.inode; }
    [[nodiscard]] const FileMeta &meta() const noexcept { return meta_; }
    [[nodiscard]] std::uint64_t offset() const noexcept { return offset_; }

private:
    struct SharedFile;
    struct OpenOp;
    struct OpenBeneathOp;
    struct ReadOp;

    TpFile(FileThreadPool &pool, SharedFile *handle, FileMeta meta) noexcept;

    FileThreadPool *pool_ = nullptr;
    SharedFile *handle_ = nullptr;
    FileMeta meta_{};
    std::uint64_t offset_ = 0;
};

struct TpFile::BeneathOpenOutcome {
    StaticOpenStatus status = StaticOpenStatus::NotFound;
    TpFile file{};
    std::size_t matched_index = 0;
    MatchedExtension matched_ext{};
    fiber::common::IoErr error = fiber::common::IoErr::None;
};

class TpFile::OpenAwaiter : public fiber::common::NonCopyable, public fiber::common::NonMovable {
public:
    OpenAwaiter(FileThreadPool &pool, std::string path) noexcept;
    ~OpenAwaiter() noexcept;

    [[nodiscard]] bool await_ready() noexcept;
    [[nodiscard]] bool await_suspend(std::coroutine_handle<> handle) noexcept;
    [[nodiscard]] fiber::common::IoResult<TpFile> await_resume() noexcept;
    [[nodiscard]] bool completed() const noexcept { return completed_; }

private:
    friend struct TpFile::OpenOp;

    void deliver_result(fiber::common::IoErr err, TpFile::SharedFile *file_handle, FileMeta meta) noexcept;

    FileThreadPool *pool_ = nullptr;
    std::string path_;
    OpenOp *op_ = nullptr;
    fiber::common::IoErr err_ = fiber::common::IoErr::None;
    TpFile::SharedFile *result_handle_ = nullptr;
    FileMeta result_meta_{};
    bool completed_ = false;
};

class TpFile::OpenBeneathAwaiter : public fiber::common::NonCopyable, public fiber::common::NonMovable {
public:
    OpenBeneathAwaiter(FileThreadPool &pool, std::shared_ptr<const RootDirHandle> root_dir,
                       StaticCandidateBatch candidates, bool pack_failed = false) noexcept;
    ~OpenBeneathAwaiter() noexcept;

    [[nodiscard]] bool await_ready() noexcept;
    [[nodiscard]] bool await_suspend(std::coroutine_handle<> handle) noexcept;
    [[nodiscard]] TpFile::BeneathOpenOutcome await_resume() noexcept;
    [[nodiscard]] bool completed() const noexcept { return completed_; }

private:
    friend struct TpFile::OpenBeneathOp;

    void deliver_result(StaticOpenStatus status, TpFile::SharedFile *file_handle, FileMeta meta,
                        std::size_t matched_index, MatchedExtension matched_ext, fiber::common::IoErr err) noexcept;

    FileThreadPool *pool_ = nullptr;
    std::shared_ptr<const RootDirHandle> root_dir_;
    StaticCandidateBatch candidates_;
    OpenBeneathOp *op_ = nullptr;
    StaticOpenStatus status_ = StaticOpenStatus::NotFound;
    TpFile::SharedFile *result_handle_ = nullptr;
    FileMeta result_meta_{};
    std::size_t matched_index_ = 0;
    MatchedExtension matched_ext_{};
    fiber::common::IoErr err_ = fiber::common::IoErr::None;
    bool pack_failed_ = false;
    bool completed_ = false;
};

class TpFile::ReadAwaiter : public fiber::common::NonCopyable, public fiber::common::NonMovable {
public:
    ReadAwaiter(TpFile &file, std::size_t size, fiber::mem::IoBuf reuse_buf = {}) noexcept;
    ~ReadAwaiter() noexcept;

    [[nodiscard]] bool await_ready() noexcept;
    [[nodiscard]] bool await_suspend(std::coroutine_handle<> handle) noexcept;
    [[nodiscard]] fiber::common::IoResult<fiber::mem::IoBuf> await_resume() noexcept;
    [[nodiscard]] bool completed() const noexcept { return completed_; }

private:
    friend struct TpFile::ReadOp;

    void deliver_result(fiber::common::IoErr err, fiber::mem::IoBuf buf) noexcept;

    TpFile *file_ = nullptr;
    std::size_t size_ = 0;
    fiber::mem::IoBuf reuse_buf_{};
    ReadOp *op_ = nullptr;
    fiber::common::IoErr err_ = fiber::common::IoErr::None;
    fiber::mem::IoBuf result_buf_{};
    bool completed_ = false;
};

} // namespace fiber::lite_nginx::static_file

#endif // FIBER_LITE_NGINX_STATIC_FILE_TP_FILE_H
