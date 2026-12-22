#include <gtest/gtest.h>

#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <future>
#include <limits>
#include <netinet/in.h>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>
#include <vector>

#ifdef __linux__
#include <sys/syscall.h>
#if __has_include(<linux/openat2.h>)
#include <linux/openat2.h>
#define FIBER_TEST_HAS_LINUX_OPENAT2 1
#endif
#endif

#include <fiber/async/Sleep.h>
#include <fiber/async/Spawn.h>
#include <fiber/async/TaskSelect.h>
#include <fiber/async/WhenAny.h>
#include <fiber/common/IoError.h>
#include <fiber/dns/DnsResolverConfig.h>
#include <fiber/event/EventLoop.h>
#include <fiber/net/IpAddress.h>
#include <fiber/net/SocketAddress.h>

#include "config/ConfigLoader.h"
#include "runtime/RuntimeBuilder.h"
#include "runtime/ServerLauncher.h"
#include "static_file/FileThreadPool.h"
#include "static_file/TpFile.h"
#include "support/ZlibReference.h"

namespace fs = std::filesystem;

namespace {

using namespace std::chrono_literals;
using fiber::lite_nginx::config::ConfigLoader;
using fiber::lite_nginx::config::LocationKind;
using fiber::lite_nginx::runtime::RuntimeBuilder;
using fiber::lite_nginx::runtime::RuntimeConfig;
using fiber::lite_nginx::runtime::ServerLauncher;
using fiber::lite_nginx::static_file::FileThreadPool;
using fiber::lite_nginx::static_file::RootDirHandle;
using fiber::lite_nginx::static_file::StaticCandidateBatch;
using fiber::lite_nginx::static_file::StaticOpenStatus;
using fiber::lite_nginx::static_file::TpFile;

bool runtime_supports_openat2(const fs::path &dir) noexcept {
#if defined(FIBER_TEST_HAS_LINUX_OPENAT2) && defined(SYS_openat2)
    const int dir_fd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir_fd < 0) {
        return false;
    }
    struct open_how how{};
    how.flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC;
    how.resolve = RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS;
    const long fd = ::syscall(SYS_openat2, dir_fd, ".", &how, sizeof(how));
    ::close(dir_fd);
    if (fd >= 0) {
        ::close(static_cast<int>(fd));
        return true;
    }
#else
    (void) dir;
#endif
    return false;
}

struct TempDir {
    fs::path path;

    explicit TempDir(std::string_view tag) {
        static std::atomic<std::uint64_t> counter{1};
        const std::uint64_t id = counter.fetch_add(1, std::memory_order_relaxed);
        path = fs::temp_directory_path() /
               ("lite_nginx_static_" + std::string(tag) + "_" + std::to_string(::getpid()) + "_" + std::to_string(id));
        std::error_code ec;
        fs::remove_all(path, ec);
        fs::create_directories(path, ec);
    }

    ~TempDir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }

    TempDir(const TempDir &) = delete;
    TempDir &operator=(const TempDir &) = delete;
};

void write_bytes(const fs::path &p, std::string_view content) {
    std::error_code ec;
    fs::create_directories(p.parent_path(), ec);
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
    out.close();
    ASSERT_TRUE(out.good()) << "failed to write " << p;
}

std::uint16_t reserve_loopback_port() {
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return 0;
    }
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = ::htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (::bind(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0) {
        ::close(fd);
        return 0;
    }
    socklen_t len = sizeof(addr);
    if (::getsockname(fd, reinterpret_cast<sockaddr *>(&addr), &len) != 0) {
        ::close(fd);
        return 0;
    }
    const std::uint16_t port = ::ntohs(addr.sin_port);
    ::close(fd);
    return port;
}

int connect_client(std::uint16_t port) {
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    timeval tv{};
    tv.tv_sec = 5;
    (void) ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void) ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = ::htonl(INADDR_LOOPBACK);
    addr.sin_port = ::htons(port);
    if (::connect(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0) {
        ::close(fd);
        return -1;
    }
    return fd;
}

struct RawHttpResponse {
    std::string raw;
    std::string status_line;
    std::string headers;
    std::string body;

    [[nodiscard]] std::string header(std::string_view name) const {
        std::string lower_name;
        lower_name.reserve(name.size());
        for (char c: name) {
            lower_name.push_back(c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c);
        }
        std::size_t pos = 0;
        while (pos < headers.size()) {
            const std::size_t line_end = headers.find("\r\n", pos);
            const std::string_view line = line_end == std::string::npos
                                                  ? std::string_view(headers).substr(pos)
                                                  : std::string_view(headers).substr(pos, line_end - pos);
            const std::size_t colon = line.find(':');
            if (colon != std::string_view::npos) {
                std::string k;
                k.reserve(colon);
                for (std::size_t i = 0; i < colon; ++i) {
                    const char c = line[i];
                    k.push_back(c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c);
                }
                if (k == lower_name) {
                    std::string_view val = line.substr(colon + 1);
                    while (!val.empty() && (val.front() == ' ' || val.front() == '\t')) {
                        val.remove_prefix(1);
                    }
                    return std::string(val);
                }
            }
            if (line_end == std::string::npos) {
                break;
            }
            pos = line_end + 2;
        }
        return {};
    }
};

std::string decode_chunked_body(std::string_view encoded) {
    std::string decoded;
    std::size_t pos = 0;
    while (pos < encoded.size()) {
        const std::size_t crlf = encoded.find("\r\n", pos);
        if (crlf == std::string_view::npos) {
            break;
        }
        const std::string_view size_str = encoded.substr(pos, crlf - pos);
        std::size_t chunk_size = 0;
        for (char c: size_str) {
            if (c >= '0' && c <= '9') {
                chunk_size = (chunk_size << 4) | static_cast<std::size_t>(c - '0');
            } else if (c >= 'a' && c <= 'f') {
                chunk_size = (chunk_size << 4) | static_cast<std::size_t>(c - 'a' + 10);
            } else if (c >= 'A' && c <= 'F') {
                chunk_size = (chunk_size << 4) | static_cast<std::size_t>(c - 'A' + 10);
            } else {
                break;
            }
        }
        pos = crlf + 2;
        if (chunk_size == 0) {
            break;
        }
        if (pos + chunk_size > encoded.size()) {
            break;
        }
        decoded.append(encoded.data() + pos, chunk_size);
        pos += chunk_size + 2;
    }
    return decoded;
}

RawHttpResponse send_request(std::uint16_t port, std::string_view raw_request) {
    RawHttpResponse resp;
    const int fd = connect_client(port);
    if (fd < 0) {
        return resp;
    }
    std::size_t sent = 0;
    while (sent < raw_request.size()) {
        const ssize_t n = ::send(fd, raw_request.data() + sent, raw_request.size() - sent, 0);
        if (n <= 0) {
            ::close(fd);
            return resp;
        }
        sent += static_cast<std::size_t>(n);
    }

    char buf[8192];
    for (;;) {
        const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
        if (n > 0) {
            resp.raw.append(buf, static_cast<std::size_t>(n));
            continue;
        }
        break;
    }
    ::close(fd);

    const std::size_t sep = resp.raw.find("\r\n\r\n");
    if (sep == std::string::npos) {
        return resp;
    }
    const std::size_t first_crlf = resp.raw.find("\r\n");
    resp.status_line = resp.raw.substr(0, first_crlf);
    if (first_crlf != std::string::npos && first_crlf + 2 <= sep) {
        resp.headers = resp.raw.substr(first_crlf + 2, sep - (first_crlf + 2));
    }
    resp.body = resp.raw.substr(sep + 4);
    if (resp.header("Transfer-Encoding") == "chunked") {
        resp.body = decode_chunked_body(resp.body);
    }
    return resp;
}

fiber::dns::SystemResolverConfig make_test_resolver_config() {
    fiber::dns::SystemResolverConfig config;
    (void) config.nameservers.add(fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), 53));
    config.timeout = 2s;
    config.attempts = 1;
    return config;
}

class StaticRuntimeHarness {
public:
    explicit StaticRuntimeHarness(const RuntimeConfig &runtime) : launcher_(loop_) {
        auto started = launcher_.start(runtime, make_test_resolver_config());
        EXPECT_TRUE(started.has_value()) << (started ? "" : started.error().message);
        if (!started) {
            return;
        }
        port_ = launcher_.bound_listeners().front().address.port();
        thread_ = std::thread([this]() { loop_.run(); });
        started_ = true;
    }

    ~StaticRuntimeHarness() {
        if (!started_) {
            return;
        }
        std::promise<void> stopped;
        auto fut = stopped.get_future();
        fiber::async::spawn(loop_, [this, &stopped]() -> fiber::async::DetachedTask {
            co_await launcher_.stop_and_wait();
            loop_.stop();
            stopped.set_value();
        });
        fut.wait();
        if (thread_.joinable()) {
            thread_.join();
        }
        launcher_.close();
    }

    [[nodiscard]] std::uint16_t port() const noexcept { return port_; }

private:
    fiber::event::EventLoop loop_;
    ServerLauncher launcher_;
    std::thread thread_;
    std::uint16_t port_ = 0;
    bool started_ = false;
};

// --- TpFile & FileThreadPool unit tests ---

TEST(StaticFileTpFileTest, OpenReadSeekAndEof) {
    TempDir tmp("tpfile_basic");
    const fs::path file_path = tmp.path / "sample.bin";
    std::string payload;
    payload.reserve(100000);
    for (int i = 0; i < 100000; ++i) {
        payload.push_back(static_cast<char>('a' + (i % 26)));
    }
    write_bytes(file_path, payload);

    FileThreadPool pool(2);
    pool.start();

    fiber::event::EventLoop loop;
    std::string read_back;
    std::string seek_read;
    bool eof_empty = false;

    fiber::async::spawn(loop, [&]() -> fiber::async::DetachedTask {
        auto opened = co_await TpFile::open(pool, file_path.string());
        EXPECT_TRUE(opened.has_value());
        if (opened) {
            TpFile file = std::move(*opened);
            EXPECT_EQ(file.size(), payload.size());
            EXPECT_EQ(file.offset(), 0U);

            while (true) {
                auto chunk = co_await file.read(16368);
                EXPECT_TRUE(chunk.has_value());
                if (!chunk) {
                    break;
                }
                if (chunk->readable() == 0) {
                    eof_empty = true;
                    break;
                }
                read_back.append(reinterpret_cast<const char *>(chunk->readable_data()), chunk->readable());
            }
            EXPECT_EQ(file.offset(), payload.size());

            file.seek(12345);
            EXPECT_EQ(file.offset(), 12345U);
            auto slice = co_await file.read(200);
            EXPECT_TRUE(slice.has_value());
            if (slice) {
                seek_read.assign(reinterpret_cast<const char *>(slice->readable_data()), slice->readable());
            }
            EXPECT_EQ(file.offset(), 12545U);
        }
        loop.stop();
    });

    loop.run();
    pool.shutdown();

    EXPECT_TRUE(eof_empty);
    EXPECT_EQ(read_back, payload);
    EXPECT_EQ(seek_read, payload.substr(12345, 200));
}

TEST(StaticFileTpFileTest, RejectsMissingAndDirectory) {
    TempDir tmp("tpfile_errors");

    FileThreadPool pool(1);
    pool.start();

    fiber::event::EventLoop loop;
    fiber::common::IoErr missing_err = fiber::common::IoErr::None;
    fiber::common::IoErr dir_err = fiber::common::IoErr::None;

    fiber::async::spawn(loop, [&]() -> fiber::async::DetachedTask {
        auto missing = co_await TpFile::open(pool, (tmp.path / "nope.txt").string());
        EXPECT_FALSE(missing.has_value());
        if (!missing) {
            missing_err = missing.error();
        }
        auto dir = co_await TpFile::open(pool, tmp.path.string());
        EXPECT_FALSE(dir.has_value());
        if (!dir) {
            dir_err = dir.error();
        }
        loop.stop();
    });

    loop.run();
    pool.shutdown();

    EXPECT_EQ(missing_err, fiber::common::IoErr::NotFound);
    EXPECT_EQ(dir_err, fiber::common::IoErr::Invalid);
}

TEST(StaticFileTpFileTest, RejectsOverlappingReadsWithBusy) {
    TempDir tmp("tpfile_overlap");
    const fs::path file_path = tmp.path / "data.bin";
    write_bytes(file_path, std::string(65536, 'z'));

    FileThreadPool pool(1);
    pool.start();

    fiber::event::EventLoop loop;
    fiber::common::IoErr second_err = fiber::common::IoErr::None;
    std::size_t winner_index = 99;
    std::promise<void> done;
    auto done_future = done.get_future();

    std::thread loop_thread([&]() { loop.run(); });
    fiber::async::spawn(loop, [&]() -> fiber::async::DetachedTask {
        auto opened = co_await TpFile::open(pool, file_path.string());
        EXPECT_TRUE(opened.has_value());
        if (opened) {
            TpFile file = std::move(*opened);
            // when_any suspends slot 0 (marking in_flight=true), then immediately polls slot 1,
            // which synchronously completes with IoErr::Busy and cancels slot 0 on destruction.
            auto outcome = co_await fiber::async::when_any([&]() { return file.read(4096); },
                                                           [&]() { return file.read(4096); });
            winner_index = outcome.index();
            if (outcome.index() == 1) {
                const auto &res = outcome.get<1>();
                EXPECT_FALSE(res.has_value());
                if (!res) {
                    second_err = res.error();
                }
            }
            // Moving TpFile after canceling an in-flight read must not assert even if the
            // background worker has not finished unwinding pread() yet.
            TpFile moved = std::move(file);
            EXPECT_TRUE(moved.valid());
        }
        done.set_value();
    });

    done_future.wait();
    // Drain pool while the EventLoop is still running so canceled callbacks execute cleanly.
    pool.shutdown();
    loop.stop();
    loop_thread.join();

    EXPECT_EQ(winner_index, 1U);
    EXPECT_EQ(second_err, fiber::common::IoErr::Busy);
}

TEST(StaticFileTpFileTest, AwaiterDestructionCancelsCleanlyUnderStress) {
    TempDir tmp("tpfile_cancel");
    const fs::path file_path = tmp.path / "big.bin";
    write_bytes(file_path, std::string(static_cast<std::size_t>(256) * 1024, 'k'));

    FileThreadPool pool(2);
    pool.start();

    fiber::event::EventLoop loop;
    std::promise<void> done;
    auto done_future = done.get_future();

    std::thread loop_thread([&]() { loop.run(); });
    fiber::async::spawn(loop, [&]() -> fiber::async::DetachedTask {
        auto root_res = RootDirHandle::open(tmp.path.string());
        EXPECT_TRUE(root_res.has_value());
        for (int iter = 0; iter < 50; ++iter) {
            // Cancel OpenAwaiter directly via when_any (destroys OpenAwaiter while suspended).
            (void) co_await fiber::async::when_any([&]() { return TpFile::open(pool, file_path.string()); },
                                                   []() { return fiber::async::sleep(0ms); });

            // Cancel OpenBeneathAwaiter directly via when_any.
            if (root_res) {
                (void) co_await fiber::async::when_any(
                        [&]() {
                            return TpFile::open_first_beneath(pool, *root_res,
                                                              std::vector<std::string>{"missing.bin", "big.bin"});
                        },
                        []() { return fiber::async::sleep(0ms); });
            }

            // Open a file, start a ReadAwaiter, and immediately cancel & move/destroy TpFile.
            auto opened = co_await TpFile::open(pool, file_path.string());
            EXPECT_TRUE(opened.has_value());
            if (opened) {
                TpFile file = std::move(*opened);
                (void) co_await fiber::async::when_any([&]() { return file.read(65536); },
                                                       []() { return fiber::async::sleep(0ms); });
                TpFile moved = std::move(file);
                EXPECT_TRUE(moved.valid());
            }
        }
        done.set_value();
    });

    done_future.wait();
    // Drain all canceled in-flight ops while loop_thread is still running (no deadlock, UAF, or leaks).
    pool.shutdown();
    loop.stop();
    loop_thread.join();
}

TEST(StaticFileTpFileTest, RejectsSeekOffsetOverflow) {
    TempDir tmp("tpfile_seek_overflow");
    const fs::path file_path = tmp.path / "sample.txt";
    write_bytes(file_path, "hello world");

    FileThreadPool pool(1);
    pool.start();

    fiber::event::EventLoop loop;
    fiber::common::IoErr overflow_err = fiber::common::IoErr::None;

    fiber::async::spawn(loop, [&]() -> fiber::async::DetachedTask {
        auto opened = co_await TpFile::open(pool, file_path.string());
        EXPECT_TRUE(opened.has_value());
        if (opened) {
            TpFile file = std::move(*opened);
            file.seek(std::numeric_limits<std::uint64_t>::max());
            auto res = co_await file.read(16);
            EXPECT_FALSE(res.has_value());
            if (!res) {
                overflow_err = res.error();
            }
        }
        loop.stop();
    });

    loop.run();
    pool.shutdown();

    EXPECT_EQ(overflow_err, fiber::common::IoErr::Invalid);
}

TEST(StaticFileTpFileTest, StaticCandidateBatchMoveLeavesSourceEmptyAndReusable) {
    StaticCandidateBatch batch;
    const std::string long_entry(150, 'a');
    for (int i = 0; i < 6; ++i) {
        ASSERT_TRUE(batch.push_back(long_entry + std::to_string(i)));
    }
    ASSERT_EQ(batch.size(), 6U);

    StaticCandidateBatch moved(std::move(batch));
    EXPECT_EQ(moved.size(), 6U);
    for (int i = 0; i < 6; ++i) {
        EXPECT_EQ(moved.at(static_cast<std::size_t>(i)), long_entry + std::to_string(i));
    }

    // Moved-from batch must be valid empty and safely reusable.
    EXPECT_TRUE(batch.empty()); // NOLINT(bugprone-use-after-move) intentionally verifying moved-from invariant
    EXPECT_EQ(batch.size(), 0U);
    ASSERT_TRUE(batch.push_back("reused.txt"));
    ASSERT_EQ(batch.size(), 1U);
    EXPECT_EQ(batch.at(0), "reused.txt");

    StaticCandidateBatch assigned;
    ASSERT_TRUE(assigned.push_back("old.txt"));
    assigned = std::move(moved);
    EXPECT_EQ(assigned.size(), 6U);
    EXPECT_EQ(assigned.at(5), long_entry + "5");
    EXPECT_TRUE(moved.empty()); // NOLINT(bugprone-use-after-move) intentionally verifying moved-from invariant
}

// --- Config & RuntimeBuilder tests ---

TEST(StaticFileConfigTest, ParsesStaticFileAndInheritedDirectives) {
    TempDir tmp("cfg_parse");
    const fs::path conf_path = tmp.path / "conf" / "site.conf";
    write_bytes(conf_path, R"(
        worker_processes 2;
        http {
            listen 8080;
            file_io_threads 3;
            default_type text/plain;
            static_cache_control "public, max-age=60";
            static_send_timeout 15s;
            static_read_chunk_size 16k;
            types {
                application/x-custom foo bar;
                text/html htm;
            }
            server {
                server_name localhost;
                static_cache_control "public, max-age=120";
                types {
                    application/x-override bar;
                }
                location /assets/*tail {
                    static_file ../public "${$path.tail}" "${$path.tail}/index.html" "index.html";
                    static_read_chunk_size 64k;
                }
                location /raw {
                    static_file ../public "raw.bin";
                    static_cache_control off;
                    default_type application/octet-stream;
                }
            }
        }
    )");

    auto cfg = ConfigLoader::load_from_file(conf_path.string());
    ASSERT_TRUE(cfg.has_value()) << cfg.error().message;
    EXPECT_EQ(cfg->http.file_io_threads, 3U);

    ASSERT_EQ(cfg->http.servers.size(), 1U);
    const auto &locs = cfg->http.servers[0].locations;
    ASSERT_EQ(locs.size(), 2U);

    EXPECT_EQ(locs[0].kind, LocationKind::StaticFile);
    EXPECT_EQ(locs[0].static_file.root_dir, (tmp.path / "public").lexically_normal().string());
    ASSERT_EQ(locs[0].static_file.candidates.size(), 3U);
    EXPECT_TRUE(locs[0].static_file.candidates[0].is_template);
    EXPECT_TRUE(locs[0].static_file.candidates[1].is_template);
    EXPECT_FALSE(locs[0].static_file.candidates[2].is_template);
    EXPECT_EQ(locs[0].static_settings.default_type, "text/plain");
    EXPECT_EQ(locs[0].static_settings.cache_control, "public, max-age=120");
    EXPECT_EQ(locs[0].static_settings.send_timeout, 15s);
    EXPECT_EQ(locs[0].static_settings.read_chunk_size, 64U * 1024U);

    EXPECT_EQ(locs[1].kind, LocationKind::StaticFile);
    EXPECT_TRUE(locs[1].static_settings.cache_control.empty());
    EXPECT_EQ(locs[1].static_settings.default_type, "application/octet-stream");
    EXPECT_EQ(locs[1].static_settings.read_chunk_size, 16U * 1024U);

    auto rt = RuntimeBuilder::build(*cfg);
    ASSERT_TRUE(rt.has_value()) << rt.error().message;
    EXPECT_EQ(rt->file_io_threads, 3U);
    // Both locations share the same deduplicated root directory.
    ASSERT_EQ(rt->static_roots.size(), 1U);
    EXPECT_EQ(rt->servers[0].locations[0].static_file.root_index, 0U);
    EXPECT_EQ(rt->servers[0].locations[1].static_file.root_index, 0U);
}

TEST(StaticFileConfigTest, RejectsInvalidStaticFileConfigs) {
    // Missing file_path argument
    {
        auto cfg = ConfigLoader::load_from_string(R"(
            http {
                listen 8080;
                server {
                    server_name localhost;
                    location /* { static_file /tmp; }
                }
            }
        )",
                                                  "missing_arg.conf");
        EXPECT_FALSE(cfg.has_value());
    }
    // Dynamic variable in root_dir
    {
        auto cfg = ConfigLoader::load_from_string(R"(
            http {
                listen 8080;
                server {
                    server_name localhost;
                    location /:dir/*tail { static_file "/tmp/${$path.dir}" "${$path.tail}"; }
                }
            }
        )",
                                                  "dyn_root.conf");
        EXPECT_FALSE(cfg.has_value());
    }
    // Mutually exclusive with proxy_pass
    {
        auto cfg = ConfigLoader::load_from_string(R"(
            http {
                listen 8080;
                server {
                    server_name localhost;
                    location /*tail {
                        static_file /tmp "${$path.tail}";
                        proxy_pass http://127.0.0.1:9001;
                    }
                }
            }
        )",
                                                  "mutex.conf");
        EXPECT_FALSE(cfg.has_value());
    }
    // Unknown $path variable fails at RuntimeBuilder compile time
    {
        auto cfg = ConfigLoader::load_from_string(R"(
            http {
                listen 8080;
                server {
                    server_name localhost;
                    location /files/*tail {
                        static_file /tmp "${$path.unknown}";
                    }
                }
            }
        )",
                                                  "bad_var.conf");
        ASSERT_TRUE(cfg.has_value()) << cfg.error().message;
        auto rt = RuntimeBuilder::build(*cfg);
        EXPECT_FALSE(rt.has_value());
    }
    // Overlong MIME extension (> 32 chars) rejected at semantic validation
    {
        auto cfg = ConfigLoader::load_from_string(R"(
            http {
                listen 8080;
                types {
                    application/x-long aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;
                }
                server {
                    server_name localhost;
                    location /*tail { static_file /tmp "${$path.tail}"; }
                }
            }
        )",
                                                  "long_ext.conf");
        EXPECT_FALSE(cfg.has_value());
    }
    // CR/LF inside static_cache_control rejected
    {
        auto cfg = ConfigLoader::load_from_string(
                "http {\n  listen 8080;\n  server {\n    server_name localhost;\n"
                "    location /*tail {\n      static_file /tmp \"${$path.tail}\";\n"
                "      static_cache_control \"public\r\nX-Injected: 1\";\n    }\n  }\n}\n",
                "crlf_cache_control.conf");
        EXPECT_FALSE(cfg.has_value());
    }
}

TEST(StaticFileRuntimeTest, StartupFailsIfRootDirMissing) {
    TempDir tmp("missing_root");
    const std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);

    std::string conf = "http {\n  listen 127.0.0.1:" + std::to_string(port) +
                       ";\n  server {\n    server_name localhost;\n"
                       "    location /*tail { static_file \"" +
                       (tmp.path / "does_not_exist").string() + "\" \"${$path.tail}\"; }\n  }\n}\n";
    auto cfg = ConfigLoader::load_from_string(conf, "inline.conf");
    ASSERT_TRUE(cfg.has_value()) << cfg.error().message;
    auto rt = RuntimeBuilder::build(*cfg);
    ASSERT_TRUE(rt.has_value()) << rt.error().message;

    fiber::event::EventLoop loop;
    ServerLauncher launcher(loop);
    auto started = launcher.start(*rt, make_test_resolver_config());
    ASSERT_FALSE(started.has_value());
    EXPECT_NE(started.error().message.find("failed to open static_file root directory"), std::string::npos)
            << started.error().message;
}

// --- End-to-end HTTP static file tests ---

TEST(StaticFileRuntimeTest, ServesFilesFallbackHead405MimeAndCacheControl) {
    TempDir tmp("e2e_basic");
    write_bytes(tmp.path / "index.html", "<h1>Root Index</h1>");
    write_bytes(tmp.path / "docs" / "index.html", "<h1>Docs Index</h1>");
    write_bytes(tmp.path / "app.js", "console.log('hi');");
    write_bytes(tmp.path / "custom.myext", "custom-data");
    write_bytes(tmp.path / "empty.txt", "");

    const std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);

    std::string conf = "worker_processes 1;\nhttp {\n  listen 127.0.0.1:" + std::to_string(port) +
                       ";\n  file_io_threads 2;\n"
                       "  types {\n    application/x-my-custom myext;\n  }\n"
                       "  server {\n    server_name localhost;\n"
                       "    location /spa/*tail {\n"
                       "      static_file \"" +
                       tmp.path.string() +
                       "\" \"${$path.tail}\" \"${$path.tail}/index.html\" \"index.html\";\n"
                       "      static_cache_control \"public, max-age=300\";\n"
                       "    }\n"
                       "    location /strict/*tail {\n"
                       "      static_file \"" +
                       tmp.path.string() +
                       "\" \"${$path.tail}\" \"${$path.tail}/index.html\";\n"
                       "    }\n"
                       "  }\n}\n";

    auto cfg = ConfigLoader::load_from_string(conf, "inline.conf");
    ASSERT_TRUE(cfg.has_value()) << cfg.error().message;
    auto rt = RuntimeBuilder::build(*cfg);
    ASSERT_TRUE(rt.has_value()) << rt.error().message;

    StaticRuntimeHarness harness(*rt);
    ASSERT_NE(harness.port(), 0);

    // 1. Exact JS file
    {
        auto r = send_request(harness.port(),
                              "GET /spa/app.js HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        EXPECT_EQ(r.status_line, "HTTP/1.1 200 OK");
        EXPECT_EQ(r.header("Content-Type"), "application/javascript");
        EXPECT_EQ(r.header("Cache-Control"), "public, max-age=300");
        EXPECT_EQ(r.header("Accept-Ranges"), "bytes");
        EXPECT_FALSE(r.header("ETag").empty());
        EXPECT_FALSE(r.header("Last-Modified").empty());
        EXPECT_EQ(r.body, "console.log('hi');");
    }

    // 2. Directory index fallback (/spa/docs/ and /spa/docs)
    {
        auto r =
                send_request(harness.port(), "GET /spa/docs/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        EXPECT_EQ(r.status_line, "HTTP/1.1 200 OK");
        EXPECT_EQ(r.header("Content-Type"), "text/html");
        EXPECT_EQ(r.body, "<h1>Docs Index</h1>");
    }
    {
        auto r = send_request(harness.port(), "GET /spa/docs HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        EXPECT_EQ(r.status_line, "HTTP/1.1 200 OK");
        EXPECT_EQ(r.body, "<h1>Docs Index</h1>");
    }

    // 3. SPA fallback for non-existent path
    {
        auto r = send_request(harness.port(),
                              "GET /spa/users/42 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        EXPECT_EQ(r.status_line, "HTTP/1.1 200 OK");
        EXPECT_EQ(r.header("Content-Type"), "text/html");
        EXPECT_EQ(r.body, "<h1>Root Index</h1>");
    }

    // 4. Strict 404 when no fallback matches (including trailing slash on regular file)
    {
        auto r = send_request(harness.port(),
                              "GET /strict/missing.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        EXPECT_EQ(r.status_line, "HTTP/1.1 404 Not Found");
    }
    {
        auto r = send_request(harness.port(),
                              "GET /strict/app.js/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        EXPECT_EQ(r.status_line, "HTTP/1.1 404 Not Found");
    }
    {
        auto r = send_request(harness.port(),
                              "GET /strict/app.js/. HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        EXPECT_EQ(r.status_line, "HTTP/1.1 404 Not Found");
    }

    // 5. Custom MIME type
    {
        auto r = send_request(harness.port(),
                              "GET /strict/custom.myext HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        EXPECT_EQ(r.status_line, "HTTP/1.1 200 OK");
        EXPECT_EQ(r.header("Content-Type"), "application/x-my-custom");
        EXPECT_EQ(r.body, "custom-data");
    }

    // 6. Empty file
    {
        auto r = send_request(harness.port(),
                              "GET /strict/empty.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        EXPECT_EQ(r.status_line, "HTTP/1.1 200 OK");
        EXPECT_EQ(r.header("Content-Length"), "0");
        EXPECT_TRUE(r.body.empty());
    }

    // 7. HEAD preserves Content-Length and sends no body
    {
        auto r = send_request(harness.port(),
                              "HEAD /spa/app.js HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        EXPECT_EQ(r.status_line, "HTTP/1.1 200 OK");
        EXPECT_EQ(r.header("Content-Length"), "18");
        EXPECT_TRUE(r.body.empty());
    }

    // 8. POST returns 405 with Allow: GET, HEAD
    {
        auto r = send_request(
                harness.port(),
                "POST /spa/app.js HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        EXPECT_EQ(r.status_line, "HTTP/1.1 405 Method Not Allowed");
        EXPECT_EQ(r.header("Allow"), "GET, HEAD");
    }
}

TEST(StaticFileRuntimeTest, EnforcesSecurityBoundaries) {
    TempDir tmp("e2e_sec");
    const fs::path root = tmp.path / "public";
    const fs::path secret = tmp.path / "secret.txt";
    write_bytes(root / "ok.txt", "safe");
    write_bytes(root / "fallback.txt", "fallback");
    write_bytes(secret, "top-secret");

    std::error_code ec;
    fs::create_symlink(secret, root / "escape_link.txt", ec);
    ASSERT_FALSE(ec) << ec.message();

    fs::create_symlink("ok.txt", root / "in_root_link.txt", ec);
    ASSERT_FALSE(ec) << ec.message();

    const fs::path exec_only_dir = root / "exec_only";
    write_bytes(exec_only_dir / "index.html", "exec-only-index");
    ASSERT_EQ(::chmod(exec_only_dir.c_str(), 0111), 0);
    struct ChmodRestore {
        fs::path dir;
        ~ChmodRestore() { (void) ::chmod(dir.c_str(), 0755); }
    } chmod_restore{exec_only_dir};

    const fs::path fifo_path = root / "named_pipe";
    ASSERT_EQ(::mkfifo(fifo_path.c_str(), 0644), 0);

    const fs::path sock_path = root / "test.sock";
    const int unix_fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    ASSERT_GE(unix_fd, 0);
    struct UnixSocketGuard {
        int fd = -1;
        ~UnixSocketGuard() {
            if (fd >= 0) {
                ::close(fd);
            }
        }
    } unix_guard{unix_fd};
    sockaddr_un un_addr{};
    un_addr.sun_family = AF_UNIX;
    ASSERT_LT(sock_path.string().size(), sizeof(un_addr.sun_path));
    std::memcpy(un_addr.sun_path, sock_path.c_str(), sock_path.string().size() + 1);
    ASSERT_EQ(::bind(unix_fd, reinterpret_cast<sockaddr *>(&un_addr), sizeof(un_addr)), 0);

    const std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);

    std::string conf = "worker_processes 1;\nhttp {\n  listen 127.0.0.1:" + std::to_string(port) +
                       ";\n  server {\n    server_name localhost;\n"
                       "    location /q {\n"
                       "      static_file \"" +
                       root.string() +
                       "\" \"${$query.f}\" \"fallback.txt\";\n"
                       "    }\n"
                       "    location /*tail {\n"
                       "      static_file \"" +
                       root.string() +
                       "\" \"${$path.tail}\" \"${$path.tail}/index.html\" \"fallback.txt\";\n"
                       "    }\n"
                       "  }\n}\n";

    auto cfg = ConfigLoader::load_from_string(conf, "inline.conf");
    ASSERT_TRUE(cfg.has_value()) << cfg.error().message;
    auto rt = RuntimeBuilder::build(*cfg);
    ASSERT_TRUE(rt.has_value()) << rt.error().message;

    StaticRuntimeHarness harness(*rt);
    ASSERT_NE(harness.port(), 0);

    // 1. Traversal via $query (with or without trailing slash) must return 403 and NOT fall back
    {
        auto r = send_request(harness.port(),
                              "GET /q?f=../secret.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        EXPECT_EQ(r.status_line, "HTTP/1.1 403 Forbidden");
    }
    {
        auto r = send_request(harness.port(), "GET /q?f=../ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        EXPECT_EQ(r.status_line, "HTTP/1.1 403 Forbidden");
    }

    // 2. Symlink escaping root must return 403
    {
        auto r = send_request(harness.port(),
                              "GET /escape_link.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        EXPECT_EQ(r.status_line, "HTTP/1.1 403 Forbidden");
    }

    // 3. FIFO and Unix domain socket must NOT hang/500 and must return 403
    {
        auto r = send_request(harness.port(),
                              "GET /named_pipe HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        EXPECT_EQ(r.status_line, "HTTP/1.1 403 Forbidden");
    }
    {
        auto r =
                send_request(harness.port(), "GET /test.sock HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        EXPECT_EQ(r.status_line, "HTTP/1.1 403 Forbidden");
    }

    // 4. Execute-only (0111) directory still advances to its index.html fallback
    {
        auto r =
                send_request(harness.port(), "GET /exec_only HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        EXPECT_EQ(r.status_line, "HTTP/1.1 200 OK");
        EXPECT_EQ(r.body, "exec-only-index");
    }
    {
        auto r = send_request(harness.port(),
                              "GET /exec_only/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        EXPECT_EQ(r.status_line, "HTTP/1.1 200 OK");
        EXPECT_EQ(r.body, "exec-only-index");
    }

    // 5. Legitimate file succeeds; in-root symlink succeeds when openat2 is available
    // (or returns 403 under O_NOFOLLOW fallback when openat2 is unavailable/blocked).
    {
        auto r = send_request(harness.port(), "GET /ok.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        EXPECT_EQ(r.status_line, "HTTP/1.1 200 OK");
        EXPECT_EQ(r.body, "safe");
    }
    {
        auto r = send_request(harness.port(),
                              "GET /in_root_link.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        if (runtime_supports_openat2(root)) {
            EXPECT_EQ(r.status_line, "HTTP/1.1 200 OK");
            EXPECT_EQ(r.body, "safe");
        } else {
            EXPECT_EQ(r.status_line, "HTTP/1.1 403 Forbidden");
        }
    }
}

TEST(StaticFileRuntimeTest, SupportsConditionalRequestsRangeIfRangeGzipAndLargeFiles) {
    TempDir tmp("e2e_proto");
    write_bytes(tmp.path / "hello.txt", "0123456789abcdefghijklmnopqrstuvwxyz");
    write_bytes(tmp.path / "empty.txt", "");
    write_bytes(tmp.path / "opaque.bin", std::string(128, 'B'));

    // Large compressible file > 3 chunks (chunk size 16k -> ~96 KiB)
    std::string large_html;
    large_html.reserve(static_cast<std::size_t>(96) * 1024);
    for (int i = 0; i < 2048; ++i) {
        large_html.append("<p>hello static file streaming line ");
        large_html.append(std::to_string(i));
        large_html.append("</p>\n");
    }
    write_bytes(tmp.path / "large.html", large_html);

    const std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);

    std::string conf = "worker_processes 1;\nhttp {\n  listen 127.0.0.1:" + std::to_string(port) +
                       ";\n  gzip on;\n  gzip_types text/plain text/html;\n  gzip_min_length 20;\n"
                       "  static_read_chunk_size 16k;\n"
                       "  server {\n    server_name localhost;\n"
                       "    location /*tail {\n"
                       "      static_file \"" +
                       tmp.path.string() +
                       "\" \"${$path.tail}\";\n"
                       "    }\n"
                       "  }\n}\n";

    auto cfg = ConfigLoader::load_from_string(conf, "inline.conf");
    ASSERT_TRUE(cfg.has_value()) << cfg.error().message;
    auto rt = RuntimeBuilder::build(*cfg);
    ASSERT_TRUE(rt.has_value()) << rt.error().message;

    StaticRuntimeHarness harness(*rt);
    ASSERT_NE(harness.port(), 0);

    // Fetch baseline ETag & Last-Modified
    auto base = send_request(harness.port(), "GET /hello.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    ASSERT_EQ(base.status_line, "HTTP/1.1 200 OK");
    const std::string etag = base.header("ETag");
    const std::string last_mod = base.header("Last-Modified");
    ASSERT_FALSE(etag.empty());
    ASSERT_FALSE(last_mod.empty());

    // 1. If-None-Match exact & weak -> 304
    {
        auto r = send_request(harness.port(), "GET /hello.txt HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: " + etag +
                                                      "\r\nConnection: close\r\n\r\n");
        EXPECT_EQ(r.status_line, "HTTP/1.1 304 Not Modified");
        EXPECT_TRUE(r.body.empty());
    }
    {
        auto r = send_request(harness.port(), "GET /hello.txt HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: W/" + etag +
                                                      "\r\nConnection: close\r\n\r\n");
        EXPECT_EQ(r.status_line, "HTTP/1.1 304 Not Modified");
    }

    // 2. If-None-Match mismatch takes precedence over matching If-Modified-Since (RFC 9110 §13.1.3)
    {
        auto r = send_request(harness.port(),
                              "GET /hello.txt HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: \"mismatch\"\r\n"
                              "If-Modified-Since: " +
                                      last_mod + "\r\nConnection: close\r\n\r\n");
        EXPECT_EQ(r.status_line, "HTTP/1.1 200 OK");
    }

    // 3. If-Modified-Since matching -> 304; older -> 200
    {
        auto r = send_request(harness.port(), "GET /hello.txt HTTP/1.1\r\nHost: localhost\r\nIf-Modified-Since: " +
                                                      last_mod + "\r\nConnection: close\r\n\r\n");
        EXPECT_EQ(r.status_line, "HTTP/1.1 304 Not Modified");
    }
    {
        auto r = send_request(harness.port(),
                              "GET /hello.txt HTTP/1.1\r\nHost: localhost\r\n"
                              "If-Modified-Since: Sun, 06 Nov 1994 08:49:37 GMT\r\nConnection: close\r\n\r\n");
        EXPECT_EQ(r.status_line, "HTTP/1.1 200 OK");
    }

    // 4. Range requests: closed, open-ended, suffix, unsatisfiable, empty file
    {
        auto r = send_request(harness.port(), "GET /hello.txt HTTP/1.1\r\nHost: localhost\r\nRange: bytes=0-9\r\n"
                                              "Accept-Encoding: gzip\r\nConnection: close\r\n\r\n");
        EXPECT_EQ(r.status_line, "HTTP/1.1 206 Partial Content");
        EXPECT_EQ(r.header("Content-Range"), "bytes 0-9/36");
        EXPECT_EQ(r.header("Content-Length"), "10");
        EXPECT_TRUE(r.header("Content-Encoding").empty());
        EXPECT_EQ(r.body, "0123456789");
    }
    {
        auto r = send_request(harness.port(), "GET /hello.txt HTTP/1.1\r\nHost: localhost\r\nRange: bytes=30-\r\n"
                                              "Connection: close\r\n\r\n");
        EXPECT_EQ(r.status_line, "HTTP/1.1 206 Partial Content");
        EXPECT_EQ(r.header("Content-Range"), "bytes 30-35/36");
        EXPECT_EQ(r.body, "uvwxyz");
    }
    {
        auto r = send_request(harness.port(), "GET /hello.txt HTTP/1.1\r\nHost: localhost\r\nRange: bytes=-5\r\n"
                                              "Connection: close\r\n\r\n");
        EXPECT_EQ(r.status_line, "HTTP/1.1 206 Partial Content");
        EXPECT_EQ(r.header("Content-Range"), "bytes 31-35/36");
        EXPECT_EQ(r.body, "vwxyz");
    }
    {
        auto r = send_request(harness.port(), "GET /hello.txt HTTP/1.1\r\nHost: localhost\r\nRange: bytes=100-200\r\n"
                                              "Connection: close\r\n\r\n");
        EXPECT_EQ(r.status_line, "HTTP/1.1 416 Range Not Satisfiable");
        EXPECT_EQ(r.header("Content-Range"), "bytes */36");
    }
    {
        auto r = send_request(harness.port(), "GET /empty.txt HTTP/1.1\r\nHost: localhost\r\nRange: bytes=0-0\r\n"
                                              "Connection: close\r\n\r\n");
        EXPECT_EQ(r.status_line, "HTTP/1.1 416 Range Not Satisfiable");
        EXPECT_EQ(r.header("Content-Range"), "bytes */0");
    }

    // 5. If-Range: matching strong ETag -> 206; weak ETag -> 200; matching date -> 206; wrong date -> 200
    {
        auto r = send_request(harness.port(),
                              "GET /hello.txt HTTP/1.1\r\nHost: localhost\r\nRange: bytes=0-3\r\nIf-Range: " + etag +
                                      "\r\nConnection: close\r\n\r\n");
        EXPECT_EQ(r.status_line, "HTTP/1.1 206 Partial Content");
        EXPECT_EQ(r.body, "0123");
    }
    {
        auto r = send_request(harness.port(),
                              "GET /hello.txt HTTP/1.1\r\nHost: localhost\r\nRange: bytes=0-3\r\nIf-Range: W/" + etag +
                                      "\r\nConnection: close\r\n\r\n");
        EXPECT_EQ(r.status_line, "HTTP/1.1 200 OK");
        EXPECT_EQ(r.body, "0123456789abcdefghijklmnopqrstuvwxyz");
    }
    {
        auto r =
                send_request(harness.port(),
                             "GET /hello.txt HTTP/1.1\r\nHost: localhost\r\nRange: bytes=0-3\r\nIf-Range: " + last_mod +
                                     "\r\nConnection: close\r\n\r\n");
        EXPECT_EQ(r.status_line, "HTTP/1.1 206 Partial Content");
        EXPECT_EQ(r.body, "0123");
    }

    // 6. Large multi-chunk streaming (plain and gzipped)
    {
        auto r = send_request(harness.port(),
                              "GET /large.html HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        EXPECT_EQ(r.status_line, "HTTP/1.1 200 OK");
        EXPECT_EQ(r.body, large_html);
    }
    {
        auto r = send_request(harness.port(), "GET /large.html HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip\r\n"
                                              "Connection: close\r\n\r\n");
        EXPECT_EQ(r.status_line, "HTTP/1.1 200 OK");
        EXPECT_EQ(r.header("Content-Encoding"), "gzip");
        EXPECT_TRUE(r.header("Accept-Ranges").empty());
        const std::string weak_etag = r.header("ETag");
        EXPECT_TRUE(weak_etag.starts_with("W/\"")) << weak_etag;

        const auto inflated = fiber::test::zlib_reference_gunzip(r.body);
        ASSERT_TRUE(inflated.ok);
        EXPECT_EQ(inflated.output, large_html);

        // Multiple Range headers fall back to 200 OK (same as comma-separated multi-range).
        auto multi_range = send_request(harness.port(), "GET /hello.txt HTTP/1.1\r\nHost: localhost\r\n"
                                                        "Range: bytes=0-4\r\nRange: bytes=10-14\r\n"
                                                        "Connection: close\r\n\r\n");
        EXPECT_EQ(multi_range.status_line, "HTTP/1.1 200 OK");
        EXPECT_EQ(multi_range.body, "0123456789abcdefghijklmnopqrstuvwxyz");

        // Multiple If-Range headers are malformed and fall back to 200 OK.
        auto multi_if_range =
                send_request(harness.port(), "GET /hello.txt HTTP/1.1\r\nHost: localhost\r\nRange: bytes=0-3\r\n"
                                             "If-Range: " +
                                                     etag + "\r\nIf-Range: " + etag + "\r\nConnection: close\r\n\r\n");
        EXPECT_EQ(multi_if_range.status_line, "HTTP/1.1 200 OK");
        EXPECT_EQ(multi_if_range.body, "0123456789abcdefghijklmnopqrstuvwxyz");

        // Sending back the weakened gzip ETag in If-None-Match yields 304 with consistent
        // weak ETag and Vary: Accept-Encoding.
        auto r304_gzip =
                send_request(harness.port(), "GET /large.html HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip\r\n"
                                             "If-None-Match: " +
                                                     weak_etag + "\r\nConnection: close\r\n\r\n");
        EXPECT_EQ(r304_gzip.status_line, "HTTP/1.1 304 Not Modified");
        EXPECT_EQ(r304_gzip.header("ETag"), weak_etag);
        EXPECT_EQ(r304_gzip.header("Vary"), "Accept-Encoding");

        // Revalidating the same compressible file without Accept-Encoding keeps strong ETag
        // and still emits Vary: Accept-Encoding (matching 200 GET).
        const std::string strong_large_etag = weak_etag.substr(2);
        auto r304_plain = send_request(
                harness.port(), "GET /large.html HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: " + strong_large_etag +
                                        "\r\nConnection: close\r\n\r\n");
        EXPECT_EQ(r304_plain.status_line, "HTTP/1.1 304 Not Modified");
        EXPECT_EQ(r304_plain.header("ETag"), strong_large_etag);
        EXPECT_EQ(r304_plain.header("Vary"), "Accept-Encoding");

        // Revalidating with Cache-Control: no-transform does not weaken ETag.
        auto r304_notransform =
                send_request(harness.port(), "GET /large.html HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip\r\n"
                                             "Cache-Control: no-transform\r\nIf-None-Match: " +
                                                     strong_large_etag + "\r\nConnection: close\r\n\r\n");
        EXPECT_EQ(r304_notransform.status_line, "HTTP/1.1 304 Not Modified");
        EXPECT_EQ(r304_notransform.header("ETag"), strong_large_etag);
        EXPECT_EQ(r304_notransform.header("Vary"), "Accept-Encoding");

        // Non-compressible file 304 keeps strong ETag and omits Vary.
        auto bin_base = send_request(harness.port(),
                                     "GET /opaque.bin HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        ASSERT_EQ(bin_base.status_line, "HTTP/1.1 200 OK");
        auto bin_304 =
                send_request(harness.port(), "GET /opaque.bin HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip\r\n"
                                             "If-None-Match: " +
                                                     bin_base.header("ETag") + "\r\nConnection: close\r\n\r\n");
        EXPECT_EQ(bin_304.status_line, "HTTP/1.1 304 Not Modified");
        EXPECT_EQ(bin_304.header("ETag"), bin_base.header("ETag"));
        EXPECT_TRUE(bin_304.header("Vary").empty());

        // HEAD on compressible file with Accept-Encoding: gzip omits uncompressed Content-Length
        // and matches GET's gzip metadata (Content-Encoding, Vary, weak ETag, no Accept-Ranges).
        auto head_gzip =
                send_request(harness.port(), "HEAD /large.html HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip\r\n"
                                             "Connection: close\r\n\r\n");
        EXPECT_EQ(head_gzip.status_line, "HTTP/1.1 200 OK");
        EXPECT_TRUE(head_gzip.header("Content-Length").empty());
        EXPECT_TRUE(head_gzip.header("Accept-Ranges").empty());
        EXPECT_EQ(head_gzip.header("Content-Encoding"), "gzip");
        EXPECT_EQ(head_gzip.header("Vary"), "Accept-Encoding");
        EXPECT_EQ(head_gzip.header("ETag"), weak_etag);
        EXPECT_TRUE(head_gzip.body.empty());

        // HEAD without Accept-Encoding (or gzip;q=0) keeps uncompressed Content-Length,
        // strong ETag, Accept-Ranges, and Vary: Accept-Encoding.
        auto head_plain = send_request(harness.port(),
                                       "HEAD /large.html HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        EXPECT_EQ(head_plain.status_line, "HTTP/1.1 200 OK");
        EXPECT_EQ(head_plain.header("Content-Length"), std::to_string(large_html.size()));
        EXPECT_EQ(head_plain.header("Accept-Ranges"), "bytes");
        EXPECT_TRUE(head_plain.header("Content-Encoding").empty());
        EXPECT_EQ(head_plain.header("Vary"), "Accept-Encoding");
        EXPECT_EQ(head_plain.header("ETag"), strong_large_etag);
        EXPECT_TRUE(head_plain.body.empty());

        auto head_q0 = send_request(harness.port(), "HEAD /large.html HTTP/1.1\r\nHost: localhost\r\n"
                                                    "Accept-Encoding: gzip;q=0\r\nConnection: close\r\n\r\n");
        EXPECT_EQ(head_q0.status_line, "HTTP/1.1 200 OK");
        EXPECT_EQ(head_q0.header("Content-Length"), std::to_string(large_html.size()));
        EXPECT_TRUE(head_q0.header("Content-Encoding").empty());
        EXPECT_EQ(head_q0.header("Vary"), "Accept-Encoding");
        EXPECT_EQ(head_q0.header("ETag"), strong_large_etag);
        EXPECT_TRUE(head_q0.body.empty());

        // HEAD with Range returns 206 uncompressed range metadata even when Accept-Encoding: gzip is set.
        auto head_range = send_request(harness.port(), "HEAD /hello.txt HTTP/1.1\r\nHost: localhost\r\n"
                                                       "Range: bytes=0-9\r\nAccept-Encoding: gzip\r\n"
                                                       "Connection: close\r\n\r\n");
        EXPECT_EQ(head_range.status_line, "HTTP/1.1 206 Partial Content");
        EXPECT_EQ(head_range.header("Content-Length"), "10");
        EXPECT_EQ(head_range.header("Content-Range"), "bytes 0-9/36");
        EXPECT_TRUE(head_range.header("Content-Encoding").empty());
        EXPECT_EQ(head_range.header("ETag"), etag);
        EXPECT_TRUE(head_range.body.empty());
    }
}

} // namespace
