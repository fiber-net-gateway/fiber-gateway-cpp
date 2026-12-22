#include <gtest/gtest.h>

#include <arpa/inet.h>
#include <array>
#include <atomic>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <future>
#include <memory>
#include <mutex>
#include <netinet/in.h>
#include <optional>
#include <poll.h>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/time.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include <openssl/sha.h>

#include "support/ZlibReference.h"

#include <fiber/async/Sleep.h>
#include <fiber/async/Spawn.h>
#include <fiber/common/IoError.h>
#include <fiber/common/util/Base64.h>
#include <fiber/dns/DnsResolverConfig.h>
#include <fiber/event/EventLoop.h>
#include <fiber/event/EventLoopGroup.h>
#include <fiber/http/ClientHttp2Exchange.h>
#include <fiber/http/ClientHttp3Exchange.h>
#include <fiber/http/Http2ClientConnection.h>
#include <fiber/http/Http3Client.h>
#include <fiber/http/HttpResponseWriter.h>
#include <fiber/http/Server.h>
#include <fiber/http/endpoint/Http2Endpoint.h>
#include <fiber/http/endpoint/Http3Endpoint.h>
#include <fiber/log/LoggerManager.h>
#include <fiber/net/TlsCredential.h>
#include <fiber/net/TlsServerHandshakeConfig.h>
#include <fiber/net/TrustStore.h>
#include <fiber/net/UdpSocket.h>
#include "config/ConfigLoader.h"
#include "logging/LoggingBuilder.h"
#include "runtime/GzipResponseWriter.h"
#include "runtime/RuntimeBuilder.h"
#include "runtime/ServerLauncher.h"

namespace {

using namespace std::chrono_literals;
using fiber::lite_nginx::config::ConfigLoader;
using fiber::lite_nginx::runtime::RuntimeBuilder;

const char kSelfSignedCertPem[] = R"(-----BEGIN CERTIFICATE-----
MIIDNTCCAh2gAwIBAgIUMBO9fbSLaNwbnh3l1qIgZpBUUS8wDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MDkyNDA5MjE0OVoXDTM2MDky
MTA5MjE0OVowFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEA4+tN+7EU3WmwFfjE4bn720reQJkTnAOUOYXg9zejQ75q
vHOpFxLU9z866mVpT7jVYAupmKfXrJ9U5Vd9znrWFzZt9rTdg+hISdujXjaEfEf+
GQ+66xthO2tAF3c6XokoqRpJR0GVInJoWaHBpV0PcvRb9AhRfuk+ja3W1dfdHnE8
LWutJCVK0HOWifIBGqpED3YMBNKZxFSKTCKLiqbxmnd6TT1fh8UI+AibEKhuJX4A
m3enMonO1PHeSOUY1dfXpZfdRdnYgjiyVyEw7oQL11r6O2LJZMJsoW912uIUnYrs
A4bDbMMfDgHe+PiyERCG62xydAlj1phGVlbGI/8HOQIDAQABo38wfTAdBgNVHQ4E
FgQUvM4+Ad+L+GYd6i4nZgRFaPkRo7UwHwYDVR0jBBgwFoAUvM4+Ad+L+GYd6i4n
ZgRFaPkRo7UwDwYDVR0TAQH/BAUwAwEB/zAaBgNVHREEEzARgglsb2NhbGhvc3SH
BH8AAAEwDgYDVR0PAQH/BAQDAgKEMA0GCSqGSIb3DQEBCwUAA4IBAQDcKUcmn20Q
+brUbTmRWuF/8b2ofBwidOLRMgURI5QbrCz204IkMZr0noNBMiErWt0Z50MzXTpv
bSDczaETkxfg7F3iToAmSQddZNkd+FF8p9rEqWhA9SkZSh8lCunWwVbr+Sk1vmPj
tJ/PyAWcZP1aO6gRmLBnjGUIgk2ieS+s5qs7Dx5nhRiVVH+cfBn9HDKshx6rToj0
550HmxM/RBOc3knNETClJieRarguPZcO1NbxRUkCES6Cit0ftPDRrNcSafdPoDqH
3wPtJ3b6ohATtMCFQFtsRXFZ7mCp5vjM+iVGkLLQv8KHUxM0x0ooRv+A2FEW5E2r
NirCTdwd5XzO
-----END CERTIFICATE-----)";

const char kSelfSignedKeyPem[] = R"(-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDj6037sRTdabAV
+MThufvbSt5AmROcA5Q5heD3N6NDvmq8c6kXEtT3PzrqZWlPuNVgC6mYp9esn1Tl
V33OetYXNm32tN2D6EhJ26NeNoR8R/4ZD7rrG2E7a0AXdzpeiSipGklHQZUicmhZ
ocGlXQ9y9Fv0CFF+6T6NrdbV190ecTwta60kJUrQc5aJ8gEaqkQPdgwE0pnEVIpM
IouKpvGad3pNPV+HxQj4CJsQqG4lfgCbd6cyic7U8d5I5RjV19ell91F2diCOLJX
ITDuhAvXWvo7Yslkwmyhb3Xa4hSdiuwDhsNswx8OAd74+LIREIbrbHJ0CWPWmEZW
VsYj/wc5AgMBAAECggEAHomvmDKg1g3MHxWG46u0uCwu3T7lZrkACjkK7HTS9ke0
K23f0Qyf5kTdkvxlgN4GEOlfHuoWNrXefSAc5iaFOvT7BNw09fCQhvzbxcrOM4y9
2gPGiqvPelOjccFy26nK/eVcviRmZAgqPSA0PwDaCg/9phPbP4Lm87rAF0TmBqbq
n5s+7MXf4iFTbRIec2zTikWfbUglhNmKr3eC/4+K+hk3TX95Wltvz6dGz+godV/L
FilwLEa+e0cSTUA8FYzYtoEUiV7/8dl8VBIvQWtx8sRNNihCmnlYrJ3N8tw/hO6F
PKpfoOo+L9uRJG4LGtAkM0Pqs9U9uN5v7F5HNMxO1QKBgQD61LhiF/ftPlTRFQm2
CrnIN4PcQtIDRar/cuwgyq3F8AAfJ5PSYD/GvitaQYxa9Ya1IM3T7UPx6L3OmJl6
updR3Mh/+6BtAYwSwoWLv0tHQ01xOe9pwML52JShVocVXQFE/UXNtuffuUpXVeWk
miVen8SI4CHLeFU+6Dfcp0l3owKBgQDonbYbB9bRVzG0gbgdp2K1pxvMQizR8IkU
GsYaT/LMooBpRBOHrane+9KCztkghjmTyDKEl7jwt65fvFl0ttkipq1ISTepV6Rt
Cmdc5PnBc+ON49/6ivTGFAdU5CY3sE/7L6ngPqZq6bq8nBJ0NPcjpfEl2JfBeND8
NisrSQEjcwKBgQDlcp1QLji/LtuLf0Eo41rbCd13KTDPiXVIw6m4vW6EuGyEE0In
mZ/9f4xMvdVUh3C4U8+04z/aFFs8l18eY310hxBp8pXn4RhvOL3M/iowgCJhRuv4
wzoYLsSXaX2cTz2QDFdEPOKTRv34Mj0le1Rf4Kp5wv1nESZ5qxceo3CTHQKBgFWb
jSR/ixB57YIH53GKY6qEuJdAl2wgAOLUQ6n1WF71Qxr6gdGCGS1GMiAP7hqpK1F2
8RiZGegFQXhcQfPRQzIcc1NSFtkMtyemF4o5fq0ycEGM5qY3M4QeZOBaIrKGAblo
vjUX+XkJUb8OFUCNKZMGBCywfJEoXIklilegw3l/AoGBALtmVrX28WQ42DOYWdKD
dmDMBg1+21d8wIWs4k5bu1LdlY8XqMnV9TAHwOwGcleK2uM3AfoLOho6HwFwdyhJ
x20XBogOziImjh+cvWNpm951EC3oWHOFYPsMjX1mRCye88LQHwm3gQ8iCIOzPj+8
RB6SahiCZEhAtLq/9Q/O1bL5
-----END PRIVATE KEY-----
)";

class TestPemFile {
public:
    TestPemFile(std::string_view tag, std::string_view data) {
        static std::atomic<std::uint32_t> next_id{1};
        path_ = "/tmp/lite_nginx_";
        path_.append(tag);
        path_.push_back('_');
        path_.append(std::to_string(static_cast<long>(::getpid())));
        path_.push_back('_');
        path_.append(std::to_string(next_id.fetch_add(1, std::memory_order_relaxed)));
        path_.append(".pem");

        std::ofstream out(path_, std::ios::binary);
        if (!out) {
            path_.clear();
            return;
        }
        out.write(data.data(), static_cast<std::streamsize>(data.size()));
        ok_ = out.good();
        if (!ok_) {
            path_.clear();
        }
    }

    ~TestPemFile() {
        if (!path_.empty()) {
            ::unlink(path_.c_str());
        }
    }

    [[nodiscard]] bool ok() const noexcept { return ok_; }
    [[nodiscard]] const std::string &path() const noexcept { return path_; }

private:
    std::string path_;
    bool ok_ = false;
};

class TestLogFile {
public:
    TestLogFile() {
        char pattern[] = "/tmp/lite_nginx_access_XXXXXX";
        const int fd = ::mkstemp(pattern);
        if (fd >= 0) {
            ::close(fd);
            path_ = pattern;
        }
    }

    ~TestLogFile() {
        if (!path_.empty()) {
            ::unlink(path_.c_str());
        }
    }

    [[nodiscard]] bool valid() const noexcept { return !path_.empty(); }
    [[nodiscard]] const std::string &path() const noexcept { return path_; }

    [[nodiscard]] std::string read() const {
        std::ifstream input(path_, std::ios::binary);
        return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
    }

private:
    std::string path_;
};

class TestScriptFile {
public:
    TestScriptFile(std::string_view tag, std::string_view source) {
        static std::atomic<std::uint32_t> next_id{1};
        path_ = "/tmp/lite_nginx_";
        path_.append(tag);
        path_.push_back('_');
        path_.append(std::to_string(static_cast<long>(::getpid())));
        path_.push_back('_');
        path_.append(std::to_string(next_id.fetch_add(1, std::memory_order_relaxed)));
        path_.append(".js");

        std::ofstream out(path_, std::ios::binary);
        if (!out) {
            path_.clear();
            return;
        }
        out.write(source.data(), static_cast<std::streamsize>(source.size()));
        ok_ = out.good();
        if (!ok_) {
            ::unlink(path_.c_str());
            path_.clear();
        }
    }

    ~TestScriptFile() {
        if (!path_.empty()) {
            ::unlink(path_.c_str());
        }
    }

    [[nodiscard]] bool ok() const noexcept { return ok_; }
    [[nodiscard]] const std::string &path() const noexcept { return path_; }

private:
    std::string path_;
    bool ok_ = false;
};

class TestLoggingScope {
public:
    TestLoggingScope() { fiber::log::LoggerManager::global().shutdown(); }
    ~TestLoggingScope() { fiber::log::LoggerManager::global().shutdown(); }
};

struct ShutdownOp {
    fiber::event::EventLoop::NotifyEntry entry;
    fiber::lite_nginx::runtime::ServerLauncher *launcher = nullptr;
    fiber::event::EventLoop *loop = nullptr;

    static void on_run(ShutdownOp *self) noexcept {
        fiber::async::spawn(*self->loop, [self]() -> fiber::async::DetachedTask {
            if (self->launcher) {
                co_await self->launcher->stop_and_wait();
            }
            self->loop->stop();
        });
    }
};

std::string recv_http_response(int fd) {
    std::string out;
    std::array<char, 4096> buf{};
    std::size_t header_end = std::string::npos;
    std::size_t content_length = 0;

    for (;;) {
        if (header_end != std::string::npos && out.size() >= header_end + content_length) {
            return out.substr(0, header_end + content_length);
        }

        ssize_t rc = ::recv(fd, buf.data(), buf.size(), 0);
        if (rc <= 0) {
            return out;
        }
        out.append(buf.data(), static_cast<std::size_t>(rc));

        if (header_end != std::string::npos) {
            continue;
        }

        std::size_t pos = out.find("\r\n\r\n");
        if (pos == std::string::npos) {
            continue;
        }
        header_end = pos + 4;

        std::size_t cl_pos = out.find("Content-Length:");
        if (cl_pos == std::string::npos) {
            return out;
        }
        cl_pos += sizeof("Content-Length:") - 1;
        while (cl_pos < pos && out[cl_pos] == ' ') {
            ++cl_pos;
        }
        std::size_t cl_end = out.find("\r\n", cl_pos);
        if (cl_end == std::string::npos) {
            return out;
        }
        content_length = static_cast<std::size_t>(std::stoul(out.substr(cl_pos, cl_end - cl_pos)));
    }
}

std::string recv_until_close(int fd) {
    std::string out;
    std::array<char, 4096> buf{};
    for (;;) {
        // NOLINTNEXTLINE(clang-analyzer-unix.BlockInCriticalSection) test thread, no lock held
        const ssize_t rc = ::recv(fd, buf.data(), buf.size(), 0);
        if (rc <= 0) {
            return out;
        }
        out.append(buf.data(), static_cast<std::size_t>(rc));
    }
}

std::string decode_chunked_body(std::string_view response) {
    const std::size_t header_end = response.find("\r\n\r\n");
    if (header_end == std::string_view::npos) {
        return {};
    }
    std::string decoded;
    std::size_t offset = header_end + 4;
    while (offset < response.size()) {
        const std::size_t line_end = response.find("\r\n", offset);
        if (line_end == std::string_view::npos) {
            return {};
        }
        std::size_t chunk_size = 0;
        auto parsed = std::from_chars(response.data() + offset, response.data() + line_end, chunk_size, 16);
        if (parsed.ec != std::errc() || parsed.ptr != response.data() + line_end) {
            return {};
        }
        offset = line_end + 2;
        if (chunk_size == 0) {
            return decoded;
        }
        if (chunk_size > response.size() - offset || response.size() - offset - chunk_size < 2 ||
            response.substr(offset + chunk_size, 2) != "\r\n") {
            return {};
        }
        decoded.append(response.substr(offset, chunk_size));
        offset += chunk_size + 2;
    }
    return {};
}

std::string gunzip_body(std::string_view compressed) {
    // Full-member decode through the independent zlib 1.3.2 reference: the
    // result must end on a validated trailer with no trailing bytes. Failures
    // surface as a gtest expectation plus an empty body, keeping historical
    // call-site comparisons working.
    const fiber::test::ZlibReferenceResult decoded = fiber::test::zlib_reference_gunzip(compressed);
    EXPECT_TRUE(decoded.ok) << "gunzip failed, zlib status " << decoded.z_status;
    return decoded.ok ? decoded.output : std::string{};
}

std::uint16_t reserve_loopback_port() {
    int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return 0;
    }

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(0);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (::bind(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0) {
        ::close(fd);
        return 0;
    }

    sockaddr_in bound{};
    socklen_t len = sizeof(bound);
    if (::getsockname(fd, reinterpret_cast<sockaddr *>(&bound), &len) != 0) {
        ::close(fd);
        return 0;
    }

    std::uint16_t port = ntohs(bound.sin_port);
    ::close(fd);
    return port;
}

int connect_client(std::uint16_t port) {
    int client = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (client < 0) {
        return -1;
    }

    timeval tv{};
    tv.tv_sec = 3;
    ::setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (::connect(client, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0) {
        ::close(client);
        return -1;
    }
    return client;
}

std::string read_http_request(int fd) {
    std::string out;
    std::array<char, 4096> buf{};
    std::size_t header_end = std::string::npos;
    std::size_t content_length = 0;

    for (;;) {
        if (header_end != std::string::npos && out.size() >= header_end + content_length) {
            return out.substr(0, header_end + content_length);
        }

        ssize_t rc = ::recv(fd, buf.data(), buf.size(), 0);
        if (rc <= 0) {
            return out;
        }
        out.append(buf.data(), static_cast<std::size_t>(rc));

        if (header_end != std::string::npos) {
            continue;
        }

        std::size_t pos = out.find("\r\n\r\n");
        if (pos == std::string::npos) {
            continue;
        }
        header_end = pos + 4;

        std::size_t cl_pos = out.find("Content-Length:");
        if (cl_pos == std::string::npos) {
            return out;
        }
        cl_pos += sizeof("Content-Length:") - 1;
        while (cl_pos < pos && out[cl_pos] == ' ') {
            ++cl_pos;
        }
        std::size_t cl_end = out.find("\r\n", cl_pos);
        if (cl_end == std::string::npos) {
            return out;
        }
        content_length = static_cast<std::size_t>(std::stoul(out.substr(cl_pos, cl_end - cl_pos)));
    }
}

bool send_all(int fd, std::string_view data) {
    while (!data.empty()) {
        const ssize_t rc = ::send(fd, data.data(), data.size(), 0);
        if (rc <= 0) {
            return false;
        }
        data.remove_prefix(static_cast<std::size_t>(rc));
    }
    return true;
}

std::string recv_until_contains(int fd, std::string_view expected) {
    std::string out;
    std::array<char, 4096> buf{};
    while (out.find(expected) == std::string::npos) {
        // NOLINTNEXTLINE(clang-analyzer-unix.BlockInCriticalSection) test thread, no lock held
        const ssize_t rc = ::recv(fd, buf.data(), buf.size(), 0);
        if (rc <= 0) {
            break;
        }
        out.append(buf.data(), static_cast<std::size_t>(rc));
    }
    return out;
}

bool socket_readable(int fd, std::chrono::milliseconds timeout) {
    pollfd descriptor{
            .fd = fd,
            .events = POLLIN,
            .revents = 0,
    };
    int rc;
    do {
        rc = ::poll(&descriptor, 1, static_cast<int>(timeout.count()));
    } while (rc < 0 && errno == EINTR);
    return rc > 0 && (descriptor.revents & (POLLIN | POLLHUP)) != 0;
}

std::string recv_available(int fd) {
    std::array<char, 4096> buf{};
    // NOLINTNEXTLINE(clang-analyzer-unix.BlockInCriticalSection) test thread, no lock held
    const ssize_t rc = ::recv(fd, buf.data(), buf.size(), MSG_DONTWAIT);
    return rc > 0 ? std::string(buf.data(), static_cast<std::size_t>(rc)) : std::string{};
}

std::string recv_exact(int fd, std::size_t expected) {
    std::string out;
    out.resize(expected);
    std::size_t offset = 0;
    while (offset < expected) {
        const ssize_t rc = ::recv(fd, out.data() + offset, expected - offset, 0);
        if (rc <= 0) {
            out.resize(offset);
            break;
        }
        offset += static_cast<std::size_t>(rc);
    }
    return out;
}

std::string http_header_value(std::string_view message, std::string_view name) {
    std::string prefix(name);
    prefix.append(":");
    std::size_t pos = message.find(prefix);
    if (pos == std::string_view::npos) {
        return {};
    }
    pos += prefix.size();
    while (pos < message.size() && (message[pos] == ' ' || message[pos] == '\t')) {
        ++pos;
    }
    std::size_t end = message.find("\r\n", pos);
    if (end == std::string_view::npos) {
        return {};
    }
    return std::string(message.substr(pos, end - pos));
}

std::string websocket_accept(std::string_view key) {
    std::string source(key);
    source.append("258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    std::array<std::uint8_t, SHA_DIGEST_LENGTH> digest{};
    if (SHA1(reinterpret_cast<const std::uint8_t *>(source.data()), source.size(), digest.data()) == nullptr) {
        return {};
    }
    std::string accept(fiber::util::base64_encoded_size(digest.size()), '\0');
    fiber::util::base64_encode_into(digest.data(), digest.size(), accept.data());
    return accept;
}

class WebSocketUpstream {
public:
    WebSocketUpstream(std::promise<std::string> *request_promise, std::promise<std::string> *body_promise) :
        request_promise_(request_promise), body_promise_(body_promise) {
        listener_fd_ = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        EXPECT_GE(listener_fd_, 0);
        if (listener_fd_ < 0) {
            return;
        }

        int yes = 1;
        ::setsockopt(listener_fd_, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(0);
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (::bind(listener_fd_, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0 ||
            ::listen(listener_fd_, 16) != 0) {
            ADD_FAILURE() << "websocket upstream listen failed: " << errno;
            ::close(listener_fd_);
            listener_fd_ = -1;
            return;
        }

        sockaddr_in bound{};
        socklen_t len = sizeof(bound);
        if (::getsockname(listener_fd_, reinterpret_cast<sockaddr *>(&bound), &len) != 0) {
            ADD_FAILURE() << "websocket upstream getsockname failed: " << errno;
            ::close(listener_fd_);
            listener_fd_ = -1;
            return;
        }
        port_ = ntohs(bound.sin_port);

        thread_ = std::thread([this]() {
            int client = ::accept4(listener_fd_, nullptr, nullptr, SOCK_CLOEXEC);
            if (client < 0) {
                publish({}, {});
                return;
            }
            timeval tv{};
            tv.tv_sec = 3;
            ::setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

            std::string request = read_http_request(client);
            if (request_promise_) {
                request_promise_->set_value(request);
                request_promise_ = nullptr;
            }

            const std::string accept = websocket_accept(http_header_value(request, "Sec-WebSocket-Key"));
            std::string response = "HTTP/1.1 101 Switching Protocols\r\n"
                                   "Connection: Upgrade\r\n"
                                   "Upgrade: websocket\r\n"
                                   "Sec-WebSocket-Accept: ";
            response.append(accept);
            response.append("\r\nSec-WebSocket-Protocol: chat\r\n\r\nserver-frame");
            (void) send_all(client, response);
            std::string body = recv_exact(client, std::string_view("client-frame").size());
            if (body_promise_) {
                body_promise_->set_value(body);
                body_promise_ = nullptr;
            }
            ::shutdown(client, SHUT_RDWR);
            ::close(client);
        });
    }

    ~WebSocketUpstream() {
        if (listener_fd_ >= 0) {
            ::shutdown(listener_fd_, SHUT_RDWR);
            ::close(listener_fd_);
        }
        if (thread_.joinable()) {
            thread_.join();
        }
        publish({}, {});
    }

    [[nodiscard]] std::uint16_t port() const noexcept { return port_; }

private:
    void publish(std::string request, std::string body) {
        if (request_promise_) {
            request_promise_->set_value(std::move(request));
            request_promise_ = nullptr;
        }
        if (body_promise_) {
            body_promise_->set_value(std::move(body));
            body_promise_ = nullptr;
        }
    }

    int listener_fd_ = -1;
    std::uint16_t port_ = 0;
    std::promise<std::string> *request_promise_ = nullptr;
    std::promise<std::string> *body_promise_ = nullptr;
    std::thread thread_{};
};

class SingleRequestUpstream {
public:
    SingleRequestUpstream(std::string response, std::promise<std::string> *request_promise) :
        response_(std::move(response)), request_promise_(request_promise) {
        listener_fd_ = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        EXPECT_GE(listener_fd_, 0);
        if (listener_fd_ < 0) {
            return;
        }

        int yes = 1;
        ::setsockopt(listener_fd_, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(0);
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (::bind(listener_fd_, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0) {
            ADD_FAILURE() << "bind failed: " << errno;
            ::close(listener_fd_);
            listener_fd_ = -1;
            return;
        }
        if (::listen(listener_fd_, 16) != 0) {
            ADD_FAILURE() << "listen failed: " << errno;
            ::close(listener_fd_);
            listener_fd_ = -1;
            return;
        }

        sockaddr_in bound{};
        socklen_t len = sizeof(bound);
        if (::getsockname(listener_fd_, reinterpret_cast<sockaddr *>(&bound), &len) != 0) {
            ADD_FAILURE() << "getsockname failed: " << errno;
            ::close(listener_fd_);
            listener_fd_ = -1;
            return;
        }
        port_ = ntohs(bound.sin_port);

        thread_ = std::thread([this]() {
            int client = ::accept4(listener_fd_, nullptr, nullptr, SOCK_CLOEXEC);
            if (client < 0) {
                if (request_promise_) {
                    request_promise_->set_value({});
                }
                return;
            }

            std::string request = read_http_request(client);
            if (request_promise_) {
                request_promise_->set_value(request);
            }

            const char *data = response_.data();
            std::size_t remaining = response_.size();
            while (remaining > 0) {
                ssize_t rc = ::send(client, data, remaining, 0);
                if (rc <= 0) {
                    break;
                }
                data += static_cast<std::size_t>(rc);
                remaining -= static_cast<std::size_t>(rc);
            }
            ::shutdown(client, SHUT_RDWR);
            ::close(client);
        });
    }

    ~SingleRequestUpstream() {
        if (listener_fd_ >= 0) {
            ::shutdown(listener_fd_, SHUT_RDWR);
            ::close(listener_fd_);
        }
        if (thread_.joinable()) {
            thread_.join();
        }
    }

    [[nodiscard]] std::uint16_t port() const noexcept { return port_; }

private:
    int listener_fd_ = -1;
    std::uint16_t port_ = 0;
    std::string response_;
    std::promise<std::string> *request_promise_ = nullptr;
    std::thread thread_{};
};

class StagedResponseUpstream {
public:
    StagedResponseUpstream(std::string first_segment, std::string tail) :
        first_segment_(std::move(first_segment)), tail_(std::move(tail)),
        first_sent_future_(first_sent_promise_.get_future()), release_future_(release_promise_.get_future().share()) {
        listener_fd_ = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        EXPECT_GE(listener_fd_, 0);
        if (listener_fd_ < 0) {
            return;
        }

        int yes = 1;
        ::setsockopt(listener_fd_, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(0);
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (::bind(listener_fd_, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0 ||
            ::listen(listener_fd_, 16) != 0) {
            ADD_FAILURE() << "staged upstream listen failed: " << errno;
            ::close(listener_fd_);
            listener_fd_ = -1;
            return;
        }

        sockaddr_in bound{};
        socklen_t len = sizeof(bound);
        if (::getsockname(listener_fd_, reinterpret_cast<sockaddr *>(&bound), &len) != 0) {
            ADD_FAILURE() << "staged upstream getsockname failed: " << errno;
            ::close(listener_fd_);
            listener_fd_ = -1;
            return;
        }
        port_ = ntohs(bound.sin_port);

        thread_ = std::thread([this]() {
            const int client = ::accept4(listener_fd_, nullptr, nullptr, SOCK_CLOEXEC);
            if (client < 0) {
                first_sent_promise_.set_value(false);
                return;
            }
            client_fd_.store(client, std::memory_order_release);
            (void) read_http_request(client);

            const bool first_sent = send_all(client, first_segment_);
            first_sent_promise_.set_value(first_sent);
            if (first_sent) {
                release_future_.wait();
                (void) send_all(client, tail_);
            }

            if (client_fd_.exchange(-1, std::memory_order_acq_rel) == client) {
                ::shutdown(client, SHUT_RDWR);
                ::close(client);
            }
        });
    }

    ~StagedResponseUpstream() {
        release_tail();
        if (listener_fd_ >= 0) {
            ::shutdown(listener_fd_, SHUT_RDWR);
            ::close(listener_fd_);
        }
        const int client = client_fd_.exchange(-1, std::memory_order_acq_rel);
        if (client >= 0) {
            ::shutdown(client, SHUT_RDWR);
            ::close(client);
        }
        if (thread_.joinable()) {
            thread_.join();
        }
    }

    [[nodiscard]] std::uint16_t port() const noexcept { return port_; }

    bool wait_for_first_segment(std::chrono::milliseconds timeout) {
        return first_sent_future_.wait_for(timeout) == std::future_status::ready && first_sent_future_.get();
    }

    void release_tail() {
        if (!tail_released_) {
            tail_released_ = true;
            release_promise_.set_value();
        }
    }

private:
    int listener_fd_ = -1;
    std::atomic<int> client_fd_{-1};
    std::uint16_t port_ = 0;
    std::string first_segment_;
    std::string tail_;
    std::promise<bool> first_sent_promise_;
    std::future<bool> first_sent_future_;
    std::promise<void> release_promise_;
    std::shared_future<void> release_future_;
    bool tail_released_ = false;
    std::thread thread_{};
};

class AbortAwareUpstream {
public:
    AbortAwareUpstream(std::promise<void> *accepted_promise, std::promise<bool> *closed_promise) :
        accepted_promise_(accepted_promise), closed_promise_(closed_promise) {
        listener_fd_ = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        EXPECT_GE(listener_fd_, 0);
        if (listener_fd_ < 0) {
            publish(false);
            return;
        }

        int yes = 1;
        ::setsockopt(listener_fd_, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(0);
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (::bind(listener_fd_, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0 ||
            ::listen(listener_fd_, 16) != 0) {
            ADD_FAILURE() << "abort-aware upstream listen failed: " << errno;
            ::close(listener_fd_);
            listener_fd_ = -1;
            publish(false);
            return;
        }

        sockaddr_in bound{};
        socklen_t len = sizeof(bound);
        if (::getsockname(listener_fd_, reinterpret_cast<sockaddr *>(&bound), &len) != 0) {
            ADD_FAILURE() << "abort-aware upstream getsockname failed: " << errno;
            ::close(listener_fd_);
            listener_fd_ = -1;
            publish(false);
            return;
        }
        port_ = ntohs(bound.sin_port);

        thread_ = std::thread([this]() {
            const int client = ::accept4(listener_fd_, nullptr, nullptr, SOCK_CLOEXEC);
            if (client < 0) {
                publish(false);
                return;
            }
            client_fd_.store(client, std::memory_order_release);
            if (accepted_promise_) {
                accepted_promise_->set_value();
                accepted_promise_ = nullptr;
            }

            timeval tv{};
            tv.tv_sec = 5;
            ::setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            (void) read_http_request(client);

            char byte = 0;
            const ssize_t rc = ::recv(client, &byte, 1, 0);
            publish(rc == 0);

            if (client_fd_.exchange(-1, std::memory_order_acq_rel) == client) {
                ::shutdown(client, SHUT_RDWR);
                ::close(client);
            }
        });
    }

    ~AbortAwareUpstream() {
        if (listener_fd_ >= 0) {
            ::shutdown(listener_fd_, SHUT_RDWR);
            ::close(listener_fd_);
        }
        const int client = client_fd_.exchange(-1, std::memory_order_acq_rel);
        if (client >= 0) {
            ::shutdown(client, SHUT_RDWR);
            ::close(client);
        }
        if (thread_.joinable()) {
            thread_.join();
        }
        publish(false);
    }

    [[nodiscard]] std::uint16_t port() const noexcept { return port_; }

private:
    void publish(bool closed) {
        if (accepted_promise_) {
            accepted_promise_->set_value();
            accepted_promise_ = nullptr;
        }
        if (closed_promise_) {
            closed_promise_->set_value(closed);
            closed_promise_ = nullptr;
        }
    }

    int listener_fd_ = -1;
    std::atomic<int> client_fd_{-1};
    std::uint16_t port_ = 0;
    std::promise<void> *accepted_promise_ = nullptr;
    std::promise<bool> *closed_promise_ = nullptr;
    std::thread thread_{};
};

class KeepAliveUpstream {
public:
    KeepAliveUpstream(std::array<std::string, 2> responses,
                      std::array<std::promise<std::string> *, 2> request_promises) :
        responses_(std::move(responses)), request_promises_(request_promises) {
        listener_fd_ = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        EXPECT_GE(listener_fd_, 0);
        if (listener_fd_ < 0) {
            return;
        }

        int yes = 1;
        ::setsockopt(listener_fd_, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(0);
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (::bind(listener_fd_, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0) {
            ADD_FAILURE() << "bind failed: " << errno;
            ::close(listener_fd_);
            listener_fd_ = -1;
            return;
        }
        if (::listen(listener_fd_, 16) != 0) {
            ADD_FAILURE() << "listen failed: " << errno;
            ::close(listener_fd_);
            listener_fd_ = -1;
            return;
        }

        sockaddr_in bound{};
        socklen_t len = sizeof(bound);
        if (::getsockname(listener_fd_, reinterpret_cast<sockaddr *>(&bound), &len) != 0) {
            ADD_FAILURE() << "getsockname failed: " << errno;
            ::close(listener_fd_);
            listener_fd_ = -1;
            return;
        }
        port_ = ntohs(bound.sin_port);

        thread_ = std::thread([this]() {
            std::size_t served = 0;
            while (listener_fd_ >= 0 && served < responses_.size()) {
                int client = ::accept4(listener_fd_, nullptr, nullptr, SOCK_CLOEXEC);
                if (client < 0) {
                    break;
                }
                ++accept_count_;

                while (served < responses_.size()) {
                    std::string request = read_http_request(client);
                    if (request.empty()) {
                        break;
                    }
                    if (request_promises_[served]) {
                        request_promises_[served]->set_value(request);
                    }

                    const char *data = responses_[served].data();
                    std::size_t remaining = responses_[served].size();
                    while (remaining > 0) {
                        ssize_t rc = ::send(client, data, remaining, 0);
                        if (rc <= 0) {
                            break;
                        }
                        data += static_cast<std::size_t>(rc);
                        remaining -= static_cast<std::size_t>(rc);
                    }
                    ++served;
                    if (remaining > 0) {
                        break;
                    }
                }

                ::shutdown(client, SHUT_RDWR);
                ::close(client);
            }
        });
    }

    ~KeepAliveUpstream() {
        if (listener_fd_ >= 0) {
            ::shutdown(listener_fd_, SHUT_RDWR);
            ::close(listener_fd_);
        }
        if (thread_.joinable()) {
            thread_.join();
        }
    }

    [[nodiscard]] std::uint16_t port() const noexcept { return port_; }
    [[nodiscard]] int accept_count() const noexcept { return accept_count_.load(); }

private:
    int listener_fd_ = -1;
    std::uint16_t port_ = 0;
    std::array<std::string, 2> responses_{};
    std::array<std::promise<std::string> *, 2> request_promises_{};
    std::atomic<int> accept_count_{0};
    std::thread thread_{};
};

// One keep-alive upstream connection across two requests: serves the first response, parks on
// the second request without answering, and reports whether the proxy closed the connection.
// The parked second exchange is the one the client-abort path must tear down while the
// connection is checked out of the pool.
class KeepAliveAbortUpstream {
public:
    KeepAliveAbortUpstream(std::string first_response, std::promise<std::string> *first_request,
                           std::promise<std::string> *second_request, std::promise<bool> *closed_promise) :
        first_response_(std::move(first_response)), first_request_(first_request), second_request_(second_request),
        closed_promise_(closed_promise) {
        listener_fd_ = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        EXPECT_GE(listener_fd_, 0);
        if (listener_fd_ < 0) {
            publish(false);
            return;
        }

        int yes = 1;
        ::setsockopt(listener_fd_, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(0);
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (::bind(listener_fd_, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0 ||
            ::listen(listener_fd_, 16) != 0) {
            ADD_FAILURE() << "keep-alive abort upstream listen failed: " << errno;
            ::close(listener_fd_);
            listener_fd_ = -1;
            publish(false);
            return;
        }

        sockaddr_in bound{};
        socklen_t len = sizeof(bound);
        if (::getsockname(listener_fd_, reinterpret_cast<sockaddr *>(&bound), &len) != 0) {
            ADD_FAILURE() << "keep-alive abort upstream getsockname failed: " << errno;
            ::close(listener_fd_);
            listener_fd_ = -1;
            publish(false);
            return;
        }
        port_ = ntohs(bound.sin_port);

        thread_ = std::thread([this]() {
            const int client = ::accept4(listener_fd_, nullptr, nullptr, SOCK_CLOEXEC);
            if (client < 0) {
                publish(false);
                return;
            }
            ++accept_count_;
            client_fd_.store(client, std::memory_order_release);

            timeval tv{};
            tv.tv_sec = 5;
            ::setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

            std::string request = read_http_request(client);
            if (!consume(first_request_, request) || !send_all(client, first_response_) ||
                !consume(second_request_, read_http_request(client))) {
                publish(false);
            } else {
                char byte = 0;
                const ssize_t rc = ::recv(client, &byte, 1, 0);
                publish(rc == 0);
            }

            if (client_fd_.exchange(-1, std::memory_order_acq_rel) == client) {
                ::shutdown(client, SHUT_RDWR);
                ::close(client);
            }
        });
    }

    ~KeepAliveAbortUpstream() {
        if (listener_fd_ >= 0) {
            ::shutdown(listener_fd_, SHUT_RDWR);
            ::close(listener_fd_);
        }
        const int client = client_fd_.exchange(-1, std::memory_order_acq_rel);
        if (client >= 0) {
            ::shutdown(client, SHUT_RDWR);
            ::close(client);
        }
        if (thread_.joinable()) {
            thread_.join();
        }
        publish(false);
    }

    [[nodiscard]] std::uint16_t port() const noexcept { return port_; }
    [[nodiscard]] int accept_count() const noexcept { return accept_count_.load(); }

private:
    static bool consume(std::promise<std::string> *&promise, const std::string &request) {
        if (request.empty()) {
            return false;
        }
        if (promise != nullptr) {
            promise->set_value(request);
            promise = nullptr;
        }
        return true;
    }

    void publish(bool closed) {
        if (first_request_ != nullptr) {
            first_request_->set_value({});
            first_request_ = nullptr;
        }
        if (second_request_ != nullptr) {
            second_request_->set_value({});
            second_request_ = nullptr;
        }
        if (closed_promise_ != nullptr) {
            closed_promise_->set_value(closed);
            closed_promise_ = nullptr;
        }
    }

    int listener_fd_ = -1;
    std::atomic<int> client_fd_{-1};
    std::uint16_t port_ = 0;
    std::string first_response_;
    std::promise<std::string> *first_request_ = nullptr;
    std::promise<std::string> *second_request_ = nullptr;
    std::promise<bool> *closed_promise_ = nullptr;
    std::atomic<int> accept_count_{0};
    std::thread thread_{};
};

// Minimal UDP nameserver on loopback: answers every A query with 127.0.0.1 and every other
// query type with an empty NOERROR answer. Lets runtime tests use DNS-name upstreams without
// depending on the host's resolver, which is what the DnsService consults for name peers.
class StubNameserver {
public:
    StubNameserver() {
        group_.start();
        std::promise<std::uint16_t> ready;
        auto ready_future = ready.get_future();
        fiber::async::spawn(group_.at(0), [this, &ready]() { return serve(&ready, &done_); });
        port_ = ready_future.get();
    }

    ~StubNameserver() {
        stop_.store(true, std::memory_order_release);
        // serve() observes stop_ on its 200ms recv cycle and closes its socket.
        // Every fd must be closed before the loop stops, so wait for it here
        // instead of relying on loop-stop cleanup.
        done_.get_future().get();
        group_.stop();
        group_.join();
    }

    [[nodiscard]] std::uint16_t port() const noexcept { return port_; }
    [[nodiscard]] std::size_t query_count() const noexcept { return queries_.load(std::memory_order_acquire); }

    [[nodiscard]] fiber::dns::SystemResolverConfig resolver_config() const {
        fiber::dns::SystemResolverConfig config;
        EXPECT_TRUE(config.nameservers.add(fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), port_)));
        config.timeout = 2s;
        config.attempts = 1;
        return config;
    }

private:
    static constexpr std::uint16_t kTypeA = 1;
    static constexpr std::size_t kHeaderSize = 12;

    // Returns the offset just past the question section (name + type + class), or 0 if malformed.
    static std::size_t question_end(const std::uint8_t *packet, std::size_t size) noexcept {
        std::size_t offset = kHeaderSize;
        while (offset < size) {
            const std::uint8_t label = packet[offset++];
            if (label == 0) {
                return offset + 4 <= size ? offset + 4 : 0;
            }
            if (label > 63 || label > size - offset) {
                return 0;
            }
            offset += label;
        }
        return 0;
    }

    fiber::async::DetachedTask serve(std::promise<std::uint16_t> *ready, std::promise<void> *done) {
        fiber::net::UdpSocket socket(group_.at(0));
        auto bind_result = socket.bind(fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), 0), {});
        if (!bind_result) {
            ready->set_value(0);
            done->set_value();
            co_return;
        }
        ready->set_value(socket.local_addr().port());

        std::array<std::uint8_t, 512> query{};
        std::vector<std::uint8_t> response;
        while (!stop_.load(std::memory_order_acquire)) {
            auto received = co_await socket.recv_from(query.data(), query.size(), 200ms);
            if (!received) {
                continue;
            }
            const std::size_t end = question_end(query.data(), received->size);
            if (end == 0) {
                continue;
            }
            queries_.fetch_add(1, std::memory_order_acq_rel);
            const std::uint16_t qtype = static_cast<std::uint16_t>((query[end - 4] << 8U) | query[end - 3]);

            // Header: same id, QR|RD|RA + NOERROR, qdcount 1, ancount 0/1; then the echoed question.
            response.assign(query.begin(), query.begin() + static_cast<std::ptrdiff_t>(end));
            response[2] = 0x81;
            response[3] = 0x80;
            response[4] = 0;
            response[5] = 1;
            response[6] = 0;
            response[7] = qtype == kTypeA ? 1 : 0;
            response[8] = response[9] = response[10] = response[11] = 0;
            if (qtype == kTypeA) {
                static constexpr std::uint8_t kAnswer[] = {0xc0, 0x0c, 0, kTypeA, 0,   1, 0, 0,
                                                           0,    60,   0, 4,      127, 0, 0, 1};
                response.insert(response.end(), std::begin(kAnswer), std::end(kAnswer));
            }
            (void) co_await socket.send_to(response.data(), response.size(), received->peer, 1s);
        }
        socket.close();
        done->set_value();
    }

    fiber::event::EventLoopGroup group_{1};
    std::promise<void> done_{};
    std::atomic_bool stop_{false};
    std::atomic<std::size_t> queries_{0};
    std::uint16_t port_ = 0;
};

class TlsSingleRequestUpstream {
public:
    TlsSingleRequestUpstream() : cert_("upstream_cert", kSelfSignedCertPem), key_("upstream_key", kSelfSignedKeyPem) {
        EXPECT_TRUE(cert_.ok());
        EXPECT_TRUE(key_.ok());
        if (!cert_.ok() || !key_.ok()) {
            return;
        }

        fiber::net::TlsCredentialOptions tls_material{};
        tls_material.certificate_chain = fiber::net::TlsPemSource::from_file(cert_.path());
        tls_material.private_key = fiber::net::TlsPemSource::from_file(key_.path());
        auto tls_credential = fiber::net::TlsCredential::create(tls_material);
        EXPECT_TRUE(tls_credential);
        if (!tls_credential) {
            return;
        }
        tls_credential_ = std::move(*tls_credential);

        group_.start();
        std::promise<std::uint16_t> ready;
        auto ready_future = ready.get_future();
        fiber::async::spawn(group_.at(0), [this, &ready]() -> fiber::async::DetachedTask {
            fiber::http::Http2Endpoint::Options options;
            options.tls.configure_callback = &TlsSingleRequestUpstream::configure_tls;
            options.tls.configure_ctx = this;

            auto handler = [this](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
                static constexpr std::string_view kBody = "secure";
                if (const auto *host = exchange.host_header(); host != nullptr) {
                    std::lock_guard lock(mutex_);
                    host_header_.assign(host->value, host->value_len);
                }
                auto header_result = co_await exchange.send_header({
                        .kind = fiber::http::OutgoingHeaderKind::Final,
                        .status_code = 200,
                        .body = fiber::http::ResponseBodySpec::ContentLength(kBody.size()),
                        .end_stream = false,
                });
                if (header_result) {
                    (void) co_await exchange.write_all(reinterpret_cast<const std::uint8_t *>(kBody.data()),
                                                       kBody.size(), true, 3s);
                }
            };

            server_ = new fiber::http::Server(group_.at(0), std::move(handler));
            options.address = {fiber::net::IpAddress::loopback_v4(), 0};
            auto *endpoint = server_->add_endpoint<fiber::http::Http2Endpoint>(std::move(options));
            auto bind_result = server_->start();
            if (!bind_result) {
                delete server_;
                server_ = nullptr;
                ready.set_value(0);
                co_return;
            }

            ready.set_value(endpoint->local_addr().port());
            fiber::async::spawn(group_.at(0), [this]() -> fiber::async::DetachedTask { co_await server_->serve(); });
        });
        port_ = ready_future.get();
    }

    ~TlsSingleRequestUpstream() {
        if (!group_.running()) {
            return;
        }

        std::promise<void> stopped;
        auto stopped_future = stopped.get_future();
        fiber::async::spawn(group_.at(0), [this, &stopped]() -> fiber::async::DetachedTask {
            if (server_) {
                co_await server_->stop_and_wait();
            }
            group_.at(0).stop();
            stopped.set_value();
            co_return;
        });
        stopped_future.wait();
        group_.join();
        delete server_;
    }

    [[nodiscard]] std::uint16_t port() const noexcept { return port_; }

    // SNI from the most recent ClientHello and Host from the most recent request; read after the
    // downstream response has been received so the upstream side has already run.
    [[nodiscard]] std::string server_name() const {
        std::lock_guard lock(mutex_);
        return server_name_;
    }
    [[nodiscard]] std::string host_header() const {
        std::lock_guard lock(mutex_);
        return host_header_;
    }

private:
    static fiber::common::IoErr configure_tls(void *ctx, fiber::net::TlsServerHandshakeConfig &config,
                                              const fiber::tls::TlsClientHelloView &client_hello) noexcept {
        auto *self = static_cast<TlsSingleRequestUpstream *>(ctx);
        {
            std::lock_guard lock(self->mutex_);
            self->server_name_.assign(client_hello.server_name);
        }
        return config.add_borrowed_credential(self->tls_credential_);
    }

    TestPemFile cert_;
    TestPemFile key_;
    fiber::net::TlsCredential tls_credential_;
    fiber::event::EventLoopGroup group_{1};
    fiber::http::Server *server_ = nullptr;
    std::uint16_t port_ = 0;
    mutable std::mutex mutex_;
    std::string server_name_;
    std::string host_header_;
};

struct Http2WebSocketOutcome {
    fiber::common::IoErr error = fiber::common::IoErr::None;
    int status_code = 0;
    std::string connection;
    std::string upgrade;
    std::string accept;
    std::string protocol;
    std::string body;
    bool extended_connect_enabled = false;
};

struct Http2GzipOutcome {
    fiber::common::IoErr error = fiber::common::IoErr::None;
    int status_code = 0;
    std::string content_encoding;
    std::string content_length;
    std::string body;
    bool body_complete = false;
};

struct Http2RunState {
    std::atomic_bool done{false};
};

fiber::async::DetachedTask run_http2_connection(std::shared_ptr<fiber::http::Http2ClientConnection> connection,
                                                std::shared_ptr<Http2RunState> state) {
    (void) co_await connection->wait_closed();
    state->done.store(true, std::memory_order_release);
}

std::string chain_to_string(fiber::mem::IoBufChain chain) {
    std::string out;
    out.reserve(chain.readable_bytes());
    while (auto *front = chain.first_readable()) {
        out.append(reinterpret_cast<const char *>(front->readable_data()), front->readable());
        chain.consume_and_compact(front->readable());
    }
    return out;
}

fiber::async::DetachedTask run_http2_websocket_client(fiber::event::EventLoop *loop, std::uint16_t port,
                                                      std::promise<Http2WebSocketOutcome> *promise) {
    Http2WebSocketOutcome outcome;
    fiber::http::HttpClientTlsOptions tls;
    tls.server_name = "localhost";

    auto connection = std::make_shared<fiber::http::Http2ClientConnection>(*loop);
    auto connect_result = co_await connection->connect(
            fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), port), 5s, tls);
    if (!connect_result) {
        outcome.error = connect_result.error();
        promise->set_value(std::move(outcome));
        co_return;
    }

    auto run_state = std::make_shared<Http2RunState>();
    fiber::async::spawn(*loop, [connection, run_state]() { return run_http2_connection(connection, run_state); });

    fiber::mem::BufPool pool;
    fiber::http::ClientHttp2Exchange exchange(*connection, pool);
    for (int i = 0; i < 500; ++i) {
        if (exchange.extended_connect_support() == fiber::http::Http2ExtendedConnectSupport::Enabled) {
            outcome.extended_connect_enabled = true;
            break;
        }
        co_await fiber::async::sleep(1ms);
    }

    if (!outcome.extended_connect_enabled) {
        outcome.error = fiber::common::IoErr::NotSupported;
    } else {
        fiber::http::HttpHeaders headers(pool);
        headers.set("Sec-WebSocket-Version", "13");
        headers.set("Sec-WebSocket-Protocol", "chat");
        auto send_result = co_await exchange.send_request_header(
                {
                        .method = fiber::http::HttpMethod::Connect,
                        .scheme = "https",
                        .authority = "localhost",
                        .path = "/chat",
                        .protocol = "websocket",
                        .headers = &headers,
                },
                false, 2s);
        if (!send_result) {
            outcome.error = send_result.error();
        } else {
            auto header_result = co_await exchange.read_header(2s);
            if (!header_result) {
                outcome.error = header_result.error();
            } else {
                outcome.status_code = (*header_result)->status_code;
                outcome.connection = std::string((*header_result)->headers.get("connection"));
                outcome.upgrade = std::string((*header_result)->headers.get("upgrade"));
                outcome.accept = std::string((*header_result)->headers.get("sec-websocket-accept"));
                outcome.protocol = std::string((*header_result)->headers.get("sec-websocket-protocol"));

                static constexpr std::string_view kClientFrame = "client-frame";
                auto write_result = co_await exchange.write_all(
                        reinterpret_cast<const std::uint8_t *>(kClientFrame.data()), kClientFrame.size(), false, 2s);
                if (!write_result) {
                    outcome.error = write_result.error();
                } else {
                    while (outcome.body.size() < std::string_view("server-frame").size()) {
                        auto body_result = co_await exchange.read_body(64, 2s);
                        if (!body_result) {
                            outcome.error = body_result.error();
                            break;
                        }
                        const bool complete = body_result->complete();
                        outcome.body.append(chain_to_string(std::move(*body_result)));
                        if (complete) {
                            break;
                        }
                    }
                }
            }
        }
    }

    if (exchange.valid()) {
        (void) exchange.abort();
    }
    connection->shutdown();
    for (int i = 0; i < 500 && !run_state->done.load(std::memory_order_acquire); ++i) {
        co_await fiber::async::sleep(1ms);
    }
    if (!run_state->done.load(std::memory_order_acquire) && outcome.error == fiber::common::IoErr::None) {
        outcome.error = fiber::common::IoErr::TimedOut;
    }
    promise->set_value(std::move(outcome));
}

fiber::async::DetachedTask run_http2_gzip_client(fiber::event::EventLoop *loop, std::uint16_t port,
                                                 std::promise<Http2GzipOutcome> *promise,
                                                 fiber::http::HttpMethod method = fiber::http::HttpMethod::Get) {
    Http2GzipOutcome outcome;
    fiber::http::HttpClientTlsOptions tls;
    tls.server_name = "localhost";

    auto connection = std::make_shared<fiber::http::Http2ClientConnection>(*loop);
    auto connect_result = co_await connection->connect(
            fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), port), 5s, tls);
    if (!connect_result) {
        outcome.error = connect_result.error();
        promise->set_value(std::move(outcome));
        co_return;
    }

    auto run_state = std::make_shared<Http2RunState>();
    fiber::async::spawn(*loop, [connection, run_state]() { return run_http2_connection(connection, run_state); });

    fiber::mem::BufPool pool;
    fiber::http::HttpHeaders headers(pool);
    headers.set("Accept-Encoding", "gzip");
    fiber::http::ClientHttp2Exchange exchange(*connection, pool);
    auto send_result = co_await exchange.send_request_header(
            {
                    .method = method,
                    .scheme = "https",
                    .authority = "localhost",
                    .path = "/gzip",
                    .headers = &headers,
            },
            true, 2s);
    if (!send_result) {
        outcome.error = send_result.error();
    } else {
        auto header_result = co_await exchange.read_header(2s);
        if (!header_result) {
            outcome.error = header_result.error();
        } else {
            outcome.status_code = (*header_result)->status_code;
            outcome.content_encoding = std::string((*header_result)->headers.get("content-encoding"));
            outcome.content_length = std::string((*header_result)->headers.get("content-length"));
            while (!outcome.body_complete) {
                auto body_result = co_await exchange.read_body(std::size_t{64} * 1024, 2s);
                if (!body_result) {
                    outcome.error = body_result.error();
                    break;
                }
                outcome.body_complete = body_result->complete();
                outcome.body.append(chain_to_string(std::move(*body_result)));
            }
        }
    }

    connection->shutdown();
    for (int i = 0; i < 500 && !run_state->done.load(std::memory_order_acquire); ++i) {
        co_await fiber::async::sleep(1ms);
    }
    if (!run_state->done.load(std::memory_order_acquire) && outcome.error == fiber::common::IoErr::None) {
        outcome.error = fiber::common::IoErr::TimedOut;
    }
    promise->set_value(std::move(outcome));
}

struct Http3GzipOutcome {
    fiber::common::IoErr error = fiber::common::IoErr::None;
    int status_code = 0;
    std::string content_encoding;
    std::string content_length;
    std::string body;
    fiber::http::Http3RequestOutcome request_outcome = fiber::http::Http3RequestOutcome::NotSent;
    bool body_complete = false;
};

fiber::async::DetachedTask run_http3_gzip_client(fiber::quic::QuicUdpEndpoint *endpoint,
                                                 const fiber::net::SocketAddress *server_addr,
                                                 const std::string *cert_path, std::promise<Http3GzipOutcome> *promise,
                                                 fiber::http::HttpMethod method = fiber::http::HttpMethod::Get) {
    Http3GzipOutcome outcome;
    auto trust_store = fiber::net::TrustStore::create(fiber::net::TrustStoreOptions::from_file(*cert_path));
    if (!trust_store) {
        outcome.error = trust_store.error();
        promise->set_value(std::move(outcome));
        co_return;
    }
    fiber::http::Http3Client::Options client_options;
    client_options.tls.trust_store = trust_store->get();
    client_options.tls.verify_peer = true;
    fiber::http::Http3Client client(*endpoint, client_options);

    auto endpoint_started = endpoint->start();
    if (!endpoint_started) {
        outcome.error = endpoint_started.error();
        promise->set_value(std::move(outcome));
        co_return;
    }

    fiber::http::Http3ClientConnectOptions connect_options;
    connect_options.remote_addr = *server_addr;
    connect_options.server_name = "localhost";
    connect_options.handshake_timeout = 2s;
    fiber::http::Http3ClientConnection connection(client, connect_options);
    auto connected = co_await connection.connect();
    if (!connected) {
        outcome.error = connected.error().io_error;
        promise->set_value(std::move(outcome));
        co_return;
    }

    {
        fiber::mem::BufPool pool;
        fiber::http::HttpHeaders headers(pool);
        headers.set("Accept-Encoding", "gzip");
        fiber::http::ClientHttp3Exchange exchange = connection.open_exchange(pool);
        auto send_result = co_await exchange.send_request_header(
                {
                        .method = method,
                        .scheme = "https",
                        .authority = "localhost",
                        .path = "/gzip",
                        .headers = &headers,
                },
                true, 2s);
        if (!send_result) {
            outcome.error = send_result.error();
        } else {
            auto header_result = co_await exchange.read_header(2s);
            if (!header_result || *header_result == nullptr) {
                outcome.error = header_result ? fiber::common::IoErr::Invalid : header_result.error();
            } else {
                outcome.status_code = (*header_result)->status_code;
                outcome.content_encoding = std::string((*header_result)->headers.get("content-encoding"));
                outcome.content_length = std::string((*header_result)->headers.get("content-length"));
            }
        }
        while (outcome.error == fiber::common::IoErr::None && !outcome.body_complete) {
            auto body_result = co_await exchange.read_body(std::size_t{64} * 1024, 2s);
            if (!body_result) {
                outcome.error = body_result.error();
                break;
            }
            outcome.body_complete = body_result->complete();
            outcome.body.append(chain_to_string(std::move(*body_result)));
        }
        outcome.request_outcome = exchange.outcome();
    }

    connection.shutdown(fiber::http::Http3ErrorCode::NoError);
    // The endpoint's shutdown cuts the closing period short; the connection
    // object is then joined before this frame destroys it.
    co_await endpoint->shutdown();
    co_await connection.wait_closed();
    promise->set_value(std::move(outcome));
}


struct UploadTimeoutOutcome {
    fiber::common::IoErr error = fiber::common::IoErr::None;
    int status = 0;
    std::string body;
    std::string connection_header;
    bool complete = false;
    int followup_status = 0;
};

template<typename Exchange>
fiber::async::Task<void> read_upload_timeout_response(Exchange &exchange, fiber::mem::BufPool &pool,
                                                      UploadTimeoutOutcome &out, bool upload) {
    fiber::http::HttpHeaders headers(pool);
    if (upload) {
        headers.set("Content-Length", "100");
    }
    // Leave the upload stream open without sending DATA. The timeout must
    // produce a complete response without waiting for the request's END_STREAM.
    auto sent = co_await exchange.send_request_header(
            {.method = upload ? fiber::http::HttpMethod::Post : fiber::http::HttpMethod::Get,
             .scheme = "https",
             .authority = "localhost",
             .path = upload ? "/upload" : "/health",
             .headers = &headers},
            !upload, 2s);
    if (!sent) {
        out.error = sent.error();
        co_return;
    }
    auto head = co_await exchange.read_header(2s);
    if (!head) {
        out.error = head.error();
        co_return;
    }
    if (upload) {
        out.status = (*head)->status_code;
        out.connection_header = (*head)->headers.get("connection");
    } else {
        out.followup_status = (*head)->status_code;
    }
    for (;;) {
        auto body = co_await exchange.read_body(4096, 2s);
        if (!body) {
            out.error = body.error();
            co_return;
        }
        const bool complete = body->complete();
        if (upload) {
            out.body += chain_to_string(std::move(*body));
            out.complete = complete;
        }
        if (complete) {
            break;
        }
    }
}

fiber::async::DetachedTask run_http2_upload_timeout_client(fiber::event::EventLoop &loop, std::uint16_t port,
                                                           std::promise<UploadTimeoutOutcome> &promise) {
    UploadTimeoutOutcome out;
    fiber::http::HttpClientTlsOptions tls;
    tls.server_name = "localhost";
    fiber::http::Http2ClientConnection connection(loop);
    auto connected = co_await connection.connect({fiber::net::IpAddress::loopback_v4(), port}, 2s, tls);
    if (!connected) {
        out.error = connected.error();
    } else {
        fiber::mem::BufPool pool;
        {
            fiber::http::ClientHttp2Exchange exchange(connection, pool);
            co_await read_upload_timeout_response(exchange, pool, out, true);
        }
        if (out.error == fiber::common::IoErr::None) {
            fiber::http::ClientHttp2Exchange exchange(connection, pool);
            co_await read_upload_timeout_response(exchange, pool, out, false);
        }
        connection.shutdown();
        (void) co_await connection.wait_closed();
    }
    promise.set_value(std::move(out));
}

fiber::async::DetachedTask run_http3_upload_timeout_client(fiber::quic::QuicUdpEndpoint &endpoint, std::uint16_t port,
                                                           const std::string &cert_path,
                                                           std::promise<UploadTimeoutOutcome> &promise) {
    UploadTimeoutOutcome out;
    auto trust = fiber::net::TrustStore::create(fiber::net::TrustStoreOptions::from_file(cert_path));
    if (!trust) {
        out.error = trust.error();
        promise.set_value(std::move(out));
        co_return;
    }
    fiber::http::Http3Client::Options options;
    options.tls.trust_store = trust->get();
    options.tls.verify_peer = true;
    fiber::http::Http3Client client(endpoint, options);
    auto started = endpoint.start();
    if (!started) {
        out.error = started.error();
        promise.set_value(std::move(out));
        co_return;
    }
    fiber::http::Http3ClientConnectOptions connect_options;
    connect_options.remote_addr = {fiber::net::IpAddress::loopback_v4(), port};
    connect_options.server_name = "localhost";
    connect_options.handshake_timeout = 2s;
    fiber::http::Http3ClientConnection connection(client, connect_options);
    fiber::mem::BufPool pool;
    auto connected = co_await connection.connect();
    if (!connected) {
        out.error = connected.error().io_error;
    } else {
        {
            auto exchange = connection.open_exchange(pool);
            co_await read_upload_timeout_response(exchange, pool, out, true);
            (void) exchange.abort();
        }
        if (out.error == fiber::common::IoErr::None) {
            auto exchange = connection.open_exchange(pool);
            co_await read_upload_timeout_response(exchange, pool, out, false);
            (void) exchange.abort();
        }
    }
    connection.shutdown(fiber::http::Http3ErrorCode::NoError);
    co_await endpoint.shutdown();
    co_await connection.wait_closed();
    promise.set_value(std::move(out));
}

class RuntimeHarness {
public:
    explicit RuntimeHarness(const fiber::lite_nginx::runtime::RuntimeConfig &runtime) : launcher_(loop_) {
        auto resolver_config = fiber::dns::load_system_resolver_config();
        if (!resolver_config) {
            ADD_FAILURE() << fiber::dns::resolver_config_error_name(resolver_config.error().code);
            return;
        }
        start(runtime, *resolver_config);
    }

    // Runs the launcher against the given resolver (e.g. a StubNameserver) instead of the system one.
    RuntimeHarness(const fiber::lite_nginx::runtime::RuntimeConfig &runtime,
                   const fiber::dns::SystemResolverConfig &resolver_config) : launcher_(loop_) {
        start(runtime, resolver_config);
    }

private:
    void start(const fiber::lite_nginx::runtime::RuntimeConfig &runtime,
               const fiber::dns::SystemResolverConfig &resolver_config) {
        auto start_result = launcher_.start(runtime, resolver_config);
        if (!start_result.has_value()) {
            ADD_FAILURE() << start_result.error().message;
            return;
        }
        if (launcher_.bound_listeners().size() != 1U) {
            ADD_FAILURE() << "unexpected listener count";
            return;
        }
        thread_ = std::thread([this]() { loop_.run(); });
    }

public:
    ~RuntimeHarness() {
        ShutdownOp shutdown{
                .launcher = &launcher_,
                .loop = &loop_,
        };
        loop_.post<ShutdownOp, &ShutdownOp::entry, &ShutdownOp::on_run>(shutdown);
        if (thread_.joinable()) {
            thread_.join();
        }
    }

    [[nodiscard]] std::uint16_t port() const { return launcher_.bound_listeners().front().address.port(); }

private:
    fiber::event::EventLoop loop_;
    fiber::lite_nginx::runtime::ServerLauncher launcher_;
    std::thread thread_{};
};

struct StagedProxyPassOutcome {
    std::string error;
    std::string response;
    bool first_body_arrived_before_tail = false;
};

StagedProxyPassOutcome run_staged_proxy_pass(std::string_view options, bool gzip = false) {
    StagedProxyPassOutcome outcome;
    std::string source = "directive svc = http \"@backend\";\nsvc.proxyPass(";
    source.append(options);
    source.append(");");
    TestScriptFile script("http_proxy_pass_buffering", source);
    if (!script.ok()) {
        outcome.error = "create script failed";
        return outcome;
    }

    StagedResponseUpstream upstream("HTTP/1.1 200 OK\r\nContent-Length: 11\r\nContent-Type: text/plain\r\n\r\nfirst",
                                    "second");
    if (upstream.port() == 0) {
        outcome.error = "create staged upstream failed";
        return outcome;
    }

    const std::uint16_t port = reserve_loopback_port();
    if (port == 0) {
        outcome.error = "reserve listener port failed";
        return outcome;
    }

    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;
    connection_pool { keepalive_size 8; keepalive_timeout 30s; }
    upstream backend { server 127.0.0.1:UPSTREAM_PORT; }
    server {
        server_name localhost;
        location /* {
            gzip GZIP_ENABLED;
            gzip_types text/plain;
            gzip_min_length 1;
            script_file SCRIPT_PATH;
        }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("UPSTREAM_PORT"), sizeof("UPSTREAM_PORT") - 1,
                        std::to_string(upstream.port()));
    config_text.replace(config_text.find("SCRIPT_PATH"), sizeof("SCRIPT_PATH") - 1, script.path());
    config_text.replace(config_text.find("GZIP_ENABLED"), sizeof("GZIP_ENABLED") - 1, gzip ? "on" : "off");

    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(config_text, "proxy_pass_buffering.conf");
    if (!config) {
        outcome.error = config.error().message;
        return outcome;
    }
    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    if (!runtime) {
        outcome.error = runtime.error().message;
        return outcome;
    }

    RuntimeHarness harness(*runtime);
    const int client = connect_client(harness.port());
    if (client < 0) {
        outcome.error = "connect downstream failed";
        return outcome;
    }

    const std::string_view request = gzip ? "GET /stream HTTP/1.1\r\n"
                                            "Host: localhost\r\n"
                                            "Accept-Encoding: gzip\r\n"
                                            "Connection: close\r\n\r\n"
                                          : "GET /stream HTTP/1.1\r\n"
                                            "Host: localhost\r\n"
                                            "Connection: close\r\n\r\n";
    if (!send_all(client, request)) {
        outcome.error = "send downstream request failed";
        ::close(client);
        return outcome;
    }
    if (!upstream.wait_for_first_segment(3s)) {
        outcome.error = "upstream first segment was not sent";
        upstream.release_tail();
        ::close(client);
        return outcome;
    }

    outcome.response = recv_until_contains(client, "\r\n\r\n");
    const std::size_t header_end = outcome.response.find("\r\n\r\n");
    if ((header_end == std::string::npos || outcome.response.size() == header_end + 4) &&
        socket_readable(client, 500ms)) {
        outcome.response.append(recv_available(client));
    }
    outcome.first_body_arrived_before_tail =
            header_end != std::string::npos && outcome.response.size() > header_end + 4;

    upstream.release_tail();
    if (gzip) {
        outcome.response.append(recv_until_close(client));
    } else {
        outcome.response.append(recv_until_contains(client, "second"));
    }
    ::close(client);
    return outcome;
}

StagedProxyPassOutcome run_staged_direct_chunked_proxy(bool buffering) {
    StagedProxyPassOutcome outcome;
    StagedResponseUpstream upstream(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\n\r\n5\r\nfirst\r\n",
            "6\r\nsecond\r\n0\r\n\r\n");
    if (upstream.port() == 0) {
        outcome.error = "create staged upstream failed";
        return outcome;
    }

    const std::uint16_t port = reserve_loopback_port();
    if (port == 0) {
        outcome.error = "reserve listener port failed";
        return outcome;
    }

    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;
    server {
        server_name localhost;
        location /* {
            gzip on;
            gzip_types text/plain;
            gzip_min_length 1;
            proxy_buffering BUFFERING;
            proxy_pass http://127.0.0.1:UPSTREAM_PORT;
        }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("UPSTREAM_PORT"), sizeof("UPSTREAM_PORT") - 1,
                        std::to_string(upstream.port()));
    config_text.replace(config_text.find("BUFFERING"), sizeof("BUFFERING") - 1, buffering ? "on" : "off");

    auto config = ConfigLoader::load_from_string(config_text, "gzip_staged_direct_proxy.conf");
    if (!config) {
        outcome.error = config.error().message;
        return outcome;
    }
    auto runtime = RuntimeBuilder::build(*config);
    if (!runtime) {
        outcome.error = runtime.error().message;
        return outcome;
    }

    RuntimeHarness harness(*runtime);
    const int client = connect_client(harness.port());
    if (client < 0) {
        outcome.error = "connect downstream failed";
        return outcome;
    }
    static constexpr std::string_view kRequest = "GET /stream HTTP/1.1\r\n"
                                                 "Host: localhost\r\n"
                                                 "Accept-Encoding: gzip\r\n"
                                                 "Connection: close\r\n\r\n";
    if (!send_all(client, kRequest)) {
        outcome.error = "send downstream request failed";
        ::close(client);
        return outcome;
    }
    if (!upstream.wait_for_first_segment(3s)) {
        outcome.error = "upstream first segment was not sent";
        upstream.release_tail();
        ::close(client);
        return outcome;
    }

    outcome.response = recv_until_contains(client, "\r\n\r\n");
    const std::size_t header_end = outcome.response.find("\r\n\r\n");
    if ((header_end == std::string::npos || outcome.response.size() == header_end + 4) &&
        socket_readable(client, 500ms)) {
        outcome.response.append(recv_available(client));
    }
    outcome.first_body_arrived_before_tail =
            header_end != std::string::npos && outcome.response.size() > header_end + 4;

    upstream.release_tail();
    outcome.response.append(recv_until_close(client));
    ::close(client);
    return outcome;
}

TEST(LiteNginxRuntimeTest, RejectsDuplicateServerNames) {
    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(R"(
worker_processes 1;
http {
    listen 127.0.0.1:8080;

    server {
        server_name same.test;
        location /* {
            proxy_pass http://127.0.0.1:9001;
        }
    }

    server {
        server_name same.test;
        location /* {
            proxy_pass http://127.0.0.1:9002;
        }
    }
}
)",
                                                                            "dup_server_name.conf");
    ASSERT_TRUE(config.has_value());

    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_FALSE(runtime.has_value());
    EXPECT_NE(runtime.error().message.find("duplicate server_name"), std::string::npos);
}

TEST(LiteNginxRuntimeTest, BuildsHttp3ListenerRuntime) {
    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(R"(
worker_processes 1;
http {
    listen 127.0.0.1:8443 ssl http3;

    server {
        server_name localhost;
        certificate /tmp/localhost.crt;
        certificate_key /tmp/localhost.key;
        location /* {
            proxy_pass http://127.0.0.1:9001;
        }
    }
}
)",
                                                                            "http3_listener.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;

    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;
    ASSERT_EQ(runtime->listeners.size(), 1U);
    EXPECT_TRUE(runtime->listeners[0].tls);
    EXPECT_TRUE(runtime->listeners[0].http3);
    EXPECT_EQ(runtime->listeners[0].http3_alt_svc, "h3=\":8443\"; ma=86400");
}

TEST(LiteNginxRuntimeTest, BuildsProxyBufferingRuntimeAndSixtySecondDefaults) {
    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(R"(
http {
    listen 127.0.0.1:8080;

    server {
        server_name localhost;
        proxy_buffering 128k 32k;

        location /buffered {
            proxy_pass http://127.0.0.1:9001;
        }

        location /stream {
            proxy_pass http://127.0.0.1:9001;
            proxy_buffering off;
            client_max_body_size 0;
        }

        client_max_body_size 2m;
    }
}
)",
                                                                            "buffering_runtime.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;

    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;
    ASSERT_EQ(runtime->servers.size(), 1U);
    ASSERT_EQ(runtime->servers[0].locations.size(), 2U);

    const auto &buffered = runtime->servers[0].locations[0];
    EXPECT_TRUE(buffered.buffering.enabled());
    EXPECT_EQ(buffered.buffering.buffer_size, 128U * 1024U);
    EXPECT_EQ(buffered.buffering.low_water, 32U * 1024U);
    EXPECT_EQ(buffered.read_timeout, std::chrono::seconds(60));
    EXPECT_EQ(buffered.send_timeout, std::chrono::seconds(60));
    EXPECT_EQ(buffered.client_max_body_size, 2U * 1024U * 1024U);

    const auto &stream = runtime->servers[0].locations[1];
    EXPECT_FALSE(stream.buffering.enabled());
    EXPECT_EQ(stream.buffering.low_water, 0U);
    EXPECT_EQ(stream.client_max_body_size, 0U);
}

TEST(LiteNginxRuntimeTest, CompilesAccessLogInheritance) {
    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(R"(
http {
    listen 127.0.0.1:8080;
    access_log http.access "http ${$req.method}";
    server {
        server_name localhost;
        access_log off;
        location /quiet { proxy_pass http://127.0.0.1:9001; }
        location /logged/:id {
            access_log location.access "location=${$access.location} id=${$path.id}";
            proxy_pass http://127.0.0.1:9001;
        }
    }
}
)",
                                                                            "access_inheritance.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;
    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;
    ASSERT_EQ(runtime->access_logs.size(), 2U);
    EXPECT_EQ(runtime->access_log, 0U);
    EXPECT_EQ(runtime->access_logs[0].logger_name, "http.access");
    EXPECT_TRUE(runtime->access_logs[0].template_script != nullptr);
    ASSERT_EQ(runtime->servers.size(), 1U);
    EXPECT_EQ(runtime->servers[0].access_log, fiber::lite_nginx::runtime::kDisabledAccessLog);
    ASSERT_EQ(runtime->servers[0].locations.size(), 2U);
    EXPECT_EQ(runtime->servers[0].locations[0].access_log, fiber::lite_nginx::runtime::kDisabledAccessLog);
    EXPECT_EQ(runtime->servers[0].locations[1].access_log, 1U);
    EXPECT_EQ(runtime->access_logs[1].logger_name, "location.access");
    EXPECT_TRUE(runtime->access_logs[1].template_script != nullptr);
}

TEST(LiteNginxRuntimeTest, RejectsAsyncAccessLogTemplate) {
    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(R"(
http {
    listen 127.0.0.1:8080;
    access_log http.access "body=${req.readJson()}";
    server {
        server_name localhost;
        location / { proxy_pass http://127.0.0.1:9001; }
    }
}
)",
                                                                            "async_access_log.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;
    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_FALSE(runtime.has_value());
    EXPECT_NE(runtime.error().message.find("must be synchronous"), std::string::npos);
}

TEST(LiteNginxRuntimeTest, ProxiesDirectRouteMatcherLocation) {
    std::promise<std::string> upstream_request;
    auto upstream_future = upstream_request.get_future();
    SingleRequestUpstream upstream("HTTP/1.1 200 OK\r\nContent-Length: 7\r\nContent-Type: text/plain\r\n\r\nproxied",
                                   &upstream_request);
    ASSERT_NE(upstream.port(), 0);

    std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);

    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;

    server {
        server_name localhost;
        location /api/:id {
            proxy_pass http://127.0.0.1:UPSTREAM_PORT;
            proxy_set_header Host backend.internal;
            proxy_buffering 64k 48k;
        }
    }
}
)";
    std::size_t listen_marker = config_text.find("LISTEN_PORT");
    ASSERT_NE(listen_marker, std::string::npos);
    config_text.replace(listen_marker, sizeof("LISTEN_PORT") - 1, std::to_string(port));

    std::size_t upstream_marker = config_text.find("UPSTREAM_PORT");
    ASSERT_NE(upstream_marker, std::string::npos);
    config_text.replace(upstream_marker, sizeof("UPSTREAM_PORT") - 1, std::to_string(upstream.port()));

    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(config_text, "runtime_proxy.conf");
    ASSERT_TRUE(config.has_value());

    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;

    RuntimeHarness harness(*runtime);

    int client = connect_client(harness.port());
    ASSERT_GE(client, 0);

    const char request[] = "GET /api/42?x=1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    ASSERT_EQ(::send(client, request, sizeof(request) - 1, 0), static_cast<ssize_t>(sizeof(request) - 1));

    std::string response = recv_http_response(client);
    ::close(client);

    ASSERT_EQ(upstream_future.wait_for(3s), std::future_status::ready);
    std::string proxied_request = upstream_future.get();

    EXPECT_NE(response.find("HTTP/1.1 200 OK\r\n"), std::string::npos);
    EXPECT_NE(response.find("proxied"), std::string::npos);
    EXPECT_NE(proxied_request.find("GET /api/42?x=1 HTTP/1.1\r\n"), std::string::npos);
    EXPECT_NE(proxied_request.find("Host: backend.internal\r\n"), std::string::npos);
    EXPECT_EQ(proxied_request.find("Connection: close\r\n"), std::string::npos);
}

TEST(LiteNginxRuntimeTest, ProxyRejectsConnectTunnelWithNotImplemented) {
    std::promise<std::string> upstream_request;
    auto upstream_future = upstream_request.get_future();
    SingleRequestUpstream upstream("HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nproxied", &upstream_request);
    ASSERT_NE(upstream.port(), 0);

    std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);
    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;
    server {
        server_name localhost;
        location /* {
            proxy_pass http://127.0.0.1:UPSTREAM_PORT;
        }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("UPSTREAM_PORT"), sizeof("UPSTREAM_PORT") - 1,
                        std::to_string(upstream.port()));

    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(config_text, "connect_proxy.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;
    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;

    RuntimeHarness harness(*runtime);

    int client = connect_client(harness.port());
    ASSERT_GE(client, 0);

    const char request[] = "CONNECT /tunnel HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    ASSERT_EQ(::send(client, request, sizeof(request) - 1, 0), static_cast<ssize_t>(sizeof(request) - 1));

    std::string response = recv_http_response(client);
    ::close(client);

    EXPECT_NE(response.find("HTTP/1.1 501 "), std::string::npos) << response;
    EXPECT_EQ(upstream_future.wait_for(100ms), std::future_status::timeout);
}

TEST(LiteNginxRuntimeTest, RewritePathSupportsLiteralAndTemplateWhilePreservingQuery) {
    std::promise<std::string> literal_upstream_request;
    std::promise<std::string> template_upstream_request;
    auto literal_future = literal_upstream_request.get_future();
    auto template_future = template_upstream_request.get_future();
    SingleRequestUpstream literal_upstream("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", &literal_upstream_request);
    SingleRequestUpstream template_upstream("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
                                            &template_upstream_request);
    ASSERT_NE(literal_upstream.port(), 0);
    ASSERT_NE(template_upstream.port(), 0);

    std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);
    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;
    server {
        server_name localhost;
        location /literal/*tail {
            proxy_pass http://127.0.0.1:LITERAL_PORT;
            rewrite_path /v2/static;
        }
        location /template/*tail {
            proxy_pass http://127.0.0.1:TEMPLATE_PORT;
            rewrite_path "/v3/${$path.tail}";
        }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("LITERAL_PORT"), sizeof("LITERAL_PORT") - 1,
                        std::to_string(literal_upstream.port()));
    config_text.replace(config_text.find("TEMPLATE_PORT"), sizeof("TEMPLATE_PORT") - 1,
                        std::to_string(template_upstream.port()));

    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(config_text, "rewrite_path.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;
    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;
    RuntimeHarness harness(*runtime);

    int client = connect_client(harness.port());
    ASSERT_GE(client, 0);
    static constexpr std::string_view kLiteralRequest =
            "GET /literal/ignored?first=1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    ASSERT_TRUE(send_all(client, kLiteralRequest));
    const std::string literal_response = recv_http_response(client);
    ::close(client);

    client = connect_client(harness.port());
    ASSERT_GE(client, 0);
    static constexpr std::string_view kTemplateRequest =
            "GET /template/a/b?x=%2F&empty= HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    ASSERT_TRUE(send_all(client, kTemplateRequest));
    const std::string template_response = recv_http_response(client);
    ::close(client);

    ASSERT_EQ(literal_future.wait_for(3s), std::future_status::ready);
    ASSERT_EQ(template_future.wait_for(3s), std::future_status::ready);
    const std::string literal_request = literal_future.get();
    const std::string template_request = template_future.get();

    EXPECT_NE(literal_response.find("HTTP/1.1 200 OK\r\n"), std::string::npos) << literal_response;
    EXPECT_NE(template_response.find("HTTP/1.1 200 OK\r\n"), std::string::npos) << template_response;
    EXPECT_NE(literal_request.find("GET /v2/static?first=1 HTTP/1.1\r\n"), std::string::npos) << literal_request;
    EXPECT_NE(template_request.find("GET /v3/a/b?x=%2F&empty= HTTP/1.1\r\n"), std::string::npos) << template_request;
}

TEST(LiteNginxRuntimeTest, RejectsInvalidDynamicRewriteBeforeConnectingUpstream) {
    std::promise<std::string> upstream_request;
    SingleRequestUpstream upstream("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", &upstream_request);
    ASSERT_NE(upstream.port(), 0);

    std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);
    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;
    server {
        server_name localhost;
        location / {
            proxy_pass http://127.0.0.1:UPSTREAM_PORT;
            rewrite_path "${$header.x_path}";
        }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("UPSTREAM_PORT"), sizeof("UPSTREAM_PORT") - 1,
                        std::to_string(upstream.port()));

    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(config_text, "invalid_rewrite_path.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;
    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;
    RuntimeHarness harness(*runtime);

    int client = connect_client(harness.port());
    ASSERT_GE(client, 0);
    static constexpr std::string_view kRequest =
            "GET / HTTP/1.1\r\nHost: localhost\r\nX-Path: relative\r\nConnection: close\r\n\r\n";
    ASSERT_TRUE(send_all(client, kRequest));
    const std::string response = recv_http_response(client);
    ::close(client);

    EXPECT_NE(response.find("HTTP/1.1 500 Internal Server Error\r\n"), std::string::npos) << response;
}

TEST(LiteNginxRuntimeTest, ClosesUpstreamWhenClientAbortsIfConfigured) {
    std::promise<void> upstream_accepted;
    std::promise<bool> upstream_closed;
    auto accepted_future = upstream_accepted.get_future();
    auto closed_future = upstream_closed.get_future();
    AbortAwareUpstream upstream(&upstream_accepted, &upstream_closed);
    ASSERT_NE(upstream.port(), 0);

    std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);
    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;
    server {
        server_name localhost;
        proxy_close_on_client_abort on;
        location /* {
            proxy_pass http://127.0.0.1:UPSTREAM_PORT;
        }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("UPSTREAM_PORT"), sizeof("UPSTREAM_PORT") - 1,
                        std::to_string(upstream.port()));

    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(config_text, "client_abort.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;
    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;
    EXPECT_TRUE(runtime->servers[0].locations[0].close_on_client_abort);
    RuntimeHarness harness(*runtime);

    int client = connect_client(harness.port());
    ASSERT_GE(client, 0);
    static constexpr std::string_view kRequest = "GET /slow HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    ASSERT_TRUE(send_all(client, kRequest));
    if (accepted_future.wait_for(3s) != std::future_status::ready) {
        const std::string response = recv_http_response(client);
        FAIL() << "upstream was not connected; downstream response: " << response;
    }

    linger reset_on_close{.l_onoff = 1, .l_linger = 0};
    ASSERT_EQ(::setsockopt(client, SOL_SOCKET, SO_LINGER, &reset_on_close, sizeof(reset_on_close)), 0);
    ::close(client);

    ASSERT_EQ(closed_future.wait_for(3s), std::future_status::ready);
    EXPECT_TRUE(closed_future.get());
}

// worker_processes 2 makes the accept loop's round-robin put consecutive client connections on
// different workers: the first request warms the pool with an upstream connection homed on
// worker A's core, the second runs on worker B and must acquire it by stealing across loops
// (the fd is adopted onto B before the lease is delivered). Aborting the second client while
// its response is pending then exercises the close_on_client_abort teardown on the borrowing
// loop: the frame destruction fails the in-flight exchange and ProxyHandler's
// acquired.conn->close() runs where the fd is bound, never on worker A.
TEST(LiteNginxRuntimeTest, ClosesStolenUpstreamConnectionWhenClientAborts) {
    std::promise<std::string> first_request;
    std::promise<std::string> second_request;
    std::promise<bool> upstream_closed;
    auto first_future = first_request.get_future();
    auto second_future = second_request.get_future();
    auto closed_future = upstream_closed.get_future();
    KeepAliveAbortUpstream upstream("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nfirst",
                                    &first_request, &second_request, &upstream_closed);
    ASSERT_NE(upstream.port(), 0);

    std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);
    std::string config_text = R"(
worker_processes 2;
http {
    listen 127.0.0.1:LISTEN_PORT;

    connection_pool {
        keepalive_size 2;
        keepalive_timeout 30s;
        steal on;
    }

    server {
        server_name localhost;
        proxy_close_on_client_abort on;
        location /* {
            proxy_pass http://127.0.0.1:UPSTREAM_PORT;
        }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("UPSTREAM_PORT"), sizeof("UPSTREAM_PORT") - 1,
                        std::to_string(upstream.port()));

    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(config_text, "client_abort_stolen.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;
    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;
    EXPECT_TRUE(runtime->connection_pool.steal);
    EXPECT_TRUE(runtime->servers[0].locations[0].close_on_client_abort);
    RuntimeHarness harness(*runtime);

    // Worker A: complete response, returning the upstream connection to A's pool core.
    int client = connect_client(harness.port());
    ASSERT_GE(client, 0);
    static constexpr std::string_view kWarmRequest =
            "GET /warm HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    ASSERT_TRUE(send_all(client, kWarmRequest));
    const std::string warm_response = recv_http_response(client);
    ::close(client);
    ASSERT_EQ(first_future.wait_for(3s), std::future_status::ready);
    EXPECT_NE(warm_response.find("HTTP/1.1 200 OK\r\n"), std::string::npos) << warm_response;

    // Worker B: steals A's idle connection and parks in read_header awaiting the response.
    client = connect_client(harness.port());
    ASSERT_GE(client, 0);
    static constexpr std::string_view kSlowRequest =
            "GET /slow HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    ASSERT_TRUE(send_all(client, kSlowRequest));
    ASSERT_EQ(second_future.wait_for(3s), std::future_status::ready);
    EXPECT_NE(second_future.get().find("GET /slow"), std::string::npos);
    // One upstream accept for two proxied requests: the second rode the stolen connection.
    EXPECT_EQ(upstream.accept_count(), 1);

    linger reset_on_close{.l_onoff = 1, .l_linger = 0};
    ASSERT_EQ(::setsockopt(client, SOL_SOCKET, SO_LINGER, &reset_on_close, sizeof(reset_on_close)), 0);
    ::close(client);

    ASSERT_EQ(closed_future.wait_for(3s), std::future_status::ready);
    EXPECT_TRUE(closed_future.get());
    EXPECT_EQ(upstream.accept_count(), 1);
}

TEST(LiteNginxRuntimeTest, ProxiesHttp1WebSocketUpgradeByDefault) {
    std::promise<std::string> upstream_request;
    std::promise<std::string> upstream_body;
    auto request_future = upstream_request.get_future();
    auto body_future = upstream_body.get_future();
    WebSocketUpstream upstream(&upstream_request, &upstream_body);
    ASSERT_NE(upstream.port(), 0);

    std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);
    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;
    server {
        server_name localhost;
        location /* {
            proxy_pass http://127.0.0.1:UPSTREAM_PORT;
        }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("UPSTREAM_PORT"), sizeof("UPSTREAM_PORT") - 1,
                        std::to_string(upstream.port()));

    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(config_text, "websocket_proxy.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;
    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;

    RuntimeHarness harness(*runtime);
    int client = connect_client(harness.port());
    ASSERT_GE(client, 0);

    static constexpr std::string_view kRequest = "GET /chat HTTP/1.1\r\n"
                                                 "Host: localhost\r\n"
                                                 "Connection: keep-alive, Upgrade\r\n"
                                                 "Upgrade: WebSocket\r\n"
                                                 "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                                                 "Sec-WebSocket-Version: 13\r\n"
                                                 "Sec-WebSocket-Protocol: chat\r\n"
                                                 "\r\n";
    ASSERT_TRUE(send_all(client, kRequest));

    std::string response = recv_until_contains(client, "server-frame");
    EXPECT_NE(response.find("HTTP/1.1 101 Switching Protocols\r\n"), std::string::npos) << response;
    EXPECT_NE(response.find("Connection: Upgrade\r\n"), std::string::npos) << response;
    EXPECT_NE(response.find("Upgrade: websocket\r\n"), std::string::npos) << response;
    EXPECT_NE(response.find("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"), std::string::npos) << response;
    EXPECT_NE(response.find("Sec-WebSocket-Protocol: chat\r\n"), std::string::npos) << response;
    EXPECT_NE(response.find("\r\n\r\nserver-frame"), std::string::npos) << response;

    ASSERT_TRUE(send_all(client, "client-frame"));
    ASSERT_EQ(::shutdown(client, SHUT_WR), 0);

    ASSERT_EQ(request_future.wait_for(3s), std::future_status::ready);
    ASSERT_EQ(body_future.wait_for(3s), std::future_status::ready);
    const std::string proxied_request = request_future.get();
    EXPECT_EQ(body_future.get(), "client-frame");
    EXPECT_NE(proxied_request.find("GET /chat HTTP/1.1\r\n"), std::string::npos) << proxied_request;
    EXPECT_NE(proxied_request.find("Connection: Upgrade\r\n"), std::string::npos) << proxied_request;
    EXPECT_NE(proxied_request.find("Upgrade: websocket\r\n"), std::string::npos) << proxied_request;
    EXPECT_NE(proxied_request.find("Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"), std::string::npos)
            << proxied_request;
    EXPECT_EQ(proxied_request.find("keep-alive"), std::string::npos) << proxied_request;

    ::close(client);
}

TEST(LiteNginxRuntimeTest, ScriptProxyPassProxiesHttp1WebSocketWhenEnabled) {
    const std::string script_path = "/tmp/lite_nginx_http1_websocket_script_proxy_test.js";
    {
        std::ofstream file(script_path, std::ios::binary | std::ios::trunc);
        ASSERT_TRUE(file.good());
        file << "directive svc = http \"@backend\";\n"
                "svc.proxyPass({websocket: true, "
                "headers: {Connection: null, Upgrade: \"broken\", \"Sec-WebSocket-Key\": \"broken\"}, "
                "responseHeaders: {Connection: null, Upgrade: \"broken\", "
                "\"Sec-WebSocket-Accept\": \"broken\", \"X-Script-Proxy\": \"yes\"}});";
    }

    std::promise<std::string> upstream_request;
    std::promise<std::string> upstream_body;
    auto request_future = upstream_request.get_future();
    auto body_future = upstream_body.get_future();
    WebSocketUpstream upstream(&upstream_request, &upstream_body);
    ASSERT_NE(upstream.port(), 0);

    std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);
    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;
    connection_pool { keepalive_size 8; keepalive_timeout 30s; }
    upstream backend { server 127.0.0.1:UPSTREAM_PORT; }
    server {
        server_name localhost;
        location /* { script_file SCRIPT_PATH; }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("UPSTREAM_PORT"), sizeof("UPSTREAM_PORT") - 1,
                        std::to_string(upstream.port()));
    config_text.replace(config_text.find("SCRIPT_PATH"), sizeof("SCRIPT_PATH") - 1, script_path);

    auto config =
            fiber::lite_nginx::config::ConfigLoader::load_from_string(config_text, "http1_websocket_script_proxy.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;
    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;

    RuntimeHarness harness(*runtime);
    int client = connect_client(harness.port());
    ASSERT_GE(client, 0);

    static constexpr std::string_view kRequest = "GET /chat HTTP/1.1\r\n"
                                                 "Host: localhost\r\n"
                                                 "Connection: keep-alive, Upgrade\r\n"
                                                 "Upgrade: WebSocket\r\n"
                                                 "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                                                 "Sec-WebSocket-Version: 13\r\n"
                                                 "Sec-WebSocket-Protocol: chat\r\n"
                                                 "\r\n";
    ASSERT_TRUE(send_all(client, kRequest));

    std::string response = recv_until_contains(client, "server-frame");
    EXPECT_NE(response.find("HTTP/1.1 101 Switching Protocols\r\n"), std::string::npos) << response;
    EXPECT_NE(response.find("Connection: Upgrade\r\n"), std::string::npos) << response;
    EXPECT_NE(response.find("Upgrade: websocket\r\n"), std::string::npos) << response;
    EXPECT_NE(response.find("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"), std::string::npos) << response;
    EXPECT_NE(response.find("X-Script-Proxy: yes\r\n"), std::string::npos) << response;

    ASSERT_TRUE(send_all(client, "client-frame"));
    ASSERT_EQ(::shutdown(client, SHUT_WR), 0);

    ASSERT_EQ(request_future.wait_for(3s), std::future_status::ready);
    ASSERT_EQ(body_future.wait_for(3s), std::future_status::ready);
    const std::string proxied_request = request_future.get();
    EXPECT_EQ(body_future.get(), "client-frame");
    EXPECT_NE(proxied_request.find("GET /chat HTTP/1.1\r\n"), std::string::npos) << proxied_request;
    EXPECT_NE(proxied_request.find("Connection: Upgrade\r\n"), std::string::npos) << proxied_request;
    EXPECT_NE(proxied_request.find("Upgrade: websocket\r\n"), std::string::npos) << proxied_request;
    EXPECT_NE(proxied_request.find("Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"), std::string::npos)
            << proxied_request;
    EXPECT_EQ(proxied_request.find("Upgrade: broken\r\n"), std::string::npos) << proxied_request;

    ::close(client);
    ::unlink(script_path.c_str());
}

TEST(LiteNginxRuntimeTest, ProxiesHttp2WebSocketExtendedConnectByDefault) {
    TestPemFile cert("cert", kSelfSignedCertPem);
    TestPemFile key("key", kSelfSignedKeyPem);
    ASSERT_TRUE(cert.ok());
    ASSERT_TRUE(key.ok());

    std::promise<std::string> upstream_request;
    std::promise<std::string> upstream_body;
    auto request_future = upstream_request.get_future();
    auto body_future = upstream_body.get_future();
    WebSocketUpstream upstream(&upstream_request, &upstream_body);
    ASSERT_NE(upstream.port(), 0);

    std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);
    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT ssl;
    server {
        server_name localhost;
        certificate CERT_FILE;
        certificate_key KEY_FILE;
        location /* {
            proxy_pass http://127.0.0.1:UPSTREAM_PORT;
        }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("UPSTREAM_PORT"), sizeof("UPSTREAM_PORT") - 1,
                        std::to_string(upstream.port()));
    config_text.replace(config_text.find("CERT_FILE"), sizeof("CERT_FILE") - 1, cert.path());
    config_text.replace(config_text.find("KEY_FILE"), sizeof("KEY_FILE") - 1, key.path());

    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(config_text, "h2_websocket_proxy.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;
    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;

    RuntimeHarness harness(*runtime);
    fiber::event::EventLoopGroup client_group(1);
    client_group.start();
    std::promise<Http2WebSocketOutcome> client_promise;
    auto client_future = client_promise.get_future();
    fiber::async::spawn(client_group.at(0), [&]() {
        return run_http2_websocket_client(&client_group.at(0), harness.port(), &client_promise);
    });

    const std::future_status client_status = client_future.wait_for(5s);
    EXPECT_EQ(client_status, std::future_status::ready);
    Http2WebSocketOutcome outcome;
    if (client_status == std::future_status::ready) {
        outcome = client_future.get();
    }
    client_group.stop();
    client_group.join();

    ASSERT_EQ(client_status, std::future_status::ready);
    EXPECT_EQ(outcome.error, fiber::common::IoErr::None);
    EXPECT_TRUE(outcome.extended_connect_enabled);
    EXPECT_EQ(outcome.status_code, 200);
    EXPECT_TRUE(outcome.connection.empty());
    EXPECT_TRUE(outcome.upgrade.empty());
    EXPECT_TRUE(outcome.accept.empty());
    EXPECT_EQ(outcome.protocol, "chat");
    EXPECT_EQ(outcome.body, "server-frame");

    ASSERT_EQ(request_future.wait_for(3s), std::future_status::ready);
    ASSERT_EQ(body_future.wait_for(3s), std::future_status::ready);
    const std::string proxied_request = request_future.get();
    EXPECT_EQ(body_future.get(), "client-frame");
    EXPECT_NE(proxied_request.find("GET /chat HTTP/1.1\r\n"), std::string::npos) << proxied_request;
    EXPECT_NE(proxied_request.find("Connection: Upgrade\r\n"), std::string::npos) << proxied_request;
    EXPECT_NE(proxied_request.find("Upgrade: websocket\r\n"), std::string::npos) << proxied_request;
    EXPECT_NE(proxied_request.find("Sec-WebSocket-Version: 13\r\n"), std::string::npos) << proxied_request;
    const std::string generated_key = http_header_value(proxied_request, "Sec-WebSocket-Key");
    EXPECT_EQ(generated_key.size(), 24U) << proxied_request;
}

TEST(LiteNginxRuntimeTest, ScriptProxyPassTranslatesHttp2WebSocketExtendedConnectWhenEnabled) {
    const std::string script_path = "/tmp/lite_nginx_http2_websocket_script_proxy_test.js";
    {
        std::ofstream file(script_path, std::ios::binary | std::ios::trunc);
        ASSERT_TRUE(file.good());
        file << "directive svc = http \"@backend\";\n"
                "svc.proxyPass({websocket: true, "
                "responseHeaders: {Connection: \"broken\", Upgrade: \"broken\", "
                "\"Sec-WebSocket-Accept\": \"broken\"}});";
    }

    TestPemFile cert("cert", kSelfSignedCertPem);
    TestPemFile key("key", kSelfSignedKeyPem);
    ASSERT_TRUE(cert.ok());
    ASSERT_TRUE(key.ok());

    std::promise<std::string> upstream_request;
    std::promise<std::string> upstream_body;
    auto request_future = upstream_request.get_future();
    auto body_future = upstream_body.get_future();
    WebSocketUpstream upstream(&upstream_request, &upstream_body);
    ASSERT_NE(upstream.port(), 0);

    std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);
    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT ssl;
    connection_pool { keepalive_size 8; keepalive_timeout 30s; }
    upstream backend { server 127.0.0.1:UPSTREAM_PORT; }
    server {
        server_name localhost;
        certificate CERT_FILE;
        certificate_key KEY_FILE;
        location /* { script_file SCRIPT_PATH; }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("UPSTREAM_PORT"), sizeof("UPSTREAM_PORT") - 1,
                        std::to_string(upstream.port()));
    config_text.replace(config_text.find("CERT_FILE"), sizeof("CERT_FILE") - 1, cert.path());
    config_text.replace(config_text.find("KEY_FILE"), sizeof("KEY_FILE") - 1, key.path());
    config_text.replace(config_text.find("SCRIPT_PATH"), sizeof("SCRIPT_PATH") - 1, script_path);

    auto config =
            fiber::lite_nginx::config::ConfigLoader::load_from_string(config_text, "http2_websocket_script_proxy.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;
    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;

    RuntimeHarness harness(*runtime);
    fiber::event::EventLoopGroup client_group(1);
    client_group.start();
    std::promise<Http2WebSocketOutcome> client_promise;
    auto client_future = client_promise.get_future();
    fiber::async::spawn(client_group.at(0), [&]() {
        return run_http2_websocket_client(&client_group.at(0), harness.port(), &client_promise);
    });

    const std::future_status client_status = client_future.wait_for(5s);
    EXPECT_EQ(client_status, std::future_status::ready);
    Http2WebSocketOutcome outcome;
    if (client_status == std::future_status::ready) {
        outcome = client_future.get();
    }
    client_group.stop();
    client_group.join();

    ASSERT_EQ(client_status, std::future_status::ready);
    EXPECT_EQ(outcome.error, fiber::common::IoErr::None);
    EXPECT_TRUE(outcome.extended_connect_enabled);
    EXPECT_EQ(outcome.status_code, 200);
    EXPECT_TRUE(outcome.connection.empty());
    EXPECT_TRUE(outcome.upgrade.empty());
    EXPECT_TRUE(outcome.accept.empty());
    EXPECT_EQ(outcome.protocol, "chat");
    EXPECT_EQ(outcome.body, "server-frame");

    ASSERT_EQ(request_future.wait_for(3s), std::future_status::ready);
    ASSERT_EQ(body_future.wait_for(3s), std::future_status::ready);
    const std::string proxied_request = request_future.get();
    EXPECT_EQ(body_future.get(), "client-frame");
    EXPECT_NE(proxied_request.find("GET /chat HTTP/1.1\r\n"), std::string::npos) << proxied_request;
    EXPECT_NE(proxied_request.find("Connection: Upgrade\r\n"), std::string::npos) << proxied_request;
    EXPECT_NE(proxied_request.find("Upgrade: websocket\r\n"), std::string::npos) << proxied_request;
    EXPECT_NE(proxied_request.find("Sec-WebSocket-Version: 13\r\n"), std::string::npos) << proxied_request;
    EXPECT_EQ(http_header_value(proxied_request, "Sec-WebSocket-Key").size(), 24U) << proxied_request;

    ::unlink(script_path.c_str());
}

TEST(LiteNginxRuntimeTest, ProxyRegeneratesRequestContentLength) {
    std::promise<std::string> upstream_request;
    auto upstream_future = upstream_request.get_future();
    SingleRequestUpstream upstream("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", &upstream_request);
    ASSERT_NE(upstream.port(), 0);

    std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);

    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;

    server {
        server_name localhost;
        location /* {
            proxy_pass http://127.0.0.1:UPSTREAM_PORT;
            proxy_set_header Content-Length 99;
        }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("UPSTREAM_PORT"), sizeof("UPSTREAM_PORT") - 1,
                        std::to_string(upstream.port()));

    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(config_text, "request_framing.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;

    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;

    RuntimeHarness harness(*runtime);
    int client = connect_client(harness.port());
    ASSERT_GE(client, 0);

    const char request[] = "POST /upload HTTP/1.1\r\n"
                           "Host: localhost\r\n"
                           "Content-Length: 5\r\n"
                           "Connection: close\r\n"
                           "\r\n"
                           "hello";
    ASSERT_EQ(::send(client, request, sizeof(request) - 1, 0), static_cast<ssize_t>(sizeof(request) - 1));

    std::string response = recv_http_response(client);
    ::close(client);

    ASSERT_EQ(upstream_future.wait_for(3s), std::future_status::ready);
    const std::string proxied_request = upstream_future.get();
    EXPECT_NE(response.find("HTTP/1.1 200 OK\r\n"), std::string::npos) << response;
    EXPECT_NE(proxied_request.find("\r\n\r\nhello"), std::string::npos) << proxied_request;
    const std::size_t content_length = proxied_request.find("Content-Length: 5\r\n");
    ASSERT_NE(content_length, std::string::npos) << proxied_request;
    EXPECT_EQ(proxied_request.find("Content-Length:", content_length + 1), std::string::npos) << proxied_request;
    EXPECT_EQ(proxied_request.find("Content-Length: 99\r\n"), std::string::npos) << proxied_request;
    EXPECT_EQ(proxied_request.find("Transfer-Encoding:"), std::string::npos) << proxied_request;
}

TEST(LiteNginxRuntimeTest, ProxyTerminatesExpectContinueAndAllowsBodyAtExactLimit) {
    std::promise<std::string> upstream_request;
    auto upstream_future = upstream_request.get_future();
    SingleRequestUpstream upstream("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", &upstream_request);
    ASSERT_NE(upstream.port(), 0);

    const std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);

    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;
    client_max_body_size 5;

    server {
        server_name localhost;
        location /* {
            proxy_pass http://127.0.0.1:UPSTREAM_PORT;
        }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("UPSTREAM_PORT"), sizeof("UPSTREAM_PORT") - 1,
                        std::to_string(upstream.port()));

    auto config = ConfigLoader::load_from_string(config_text, "expect_continue.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;
    auto runtime = RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;

    RuntimeHarness harness(*runtime);
    const int client = connect_client(harness.port());
    ASSERT_GE(client, 0);

    const char headers[] = "POST /upload HTTP/1.1\r\n"
                           "Host: localhost\r\n"
                           "Expect: 100-continue\r\n"
                           "Content-Length: 5\r\n"
                           "Connection: close\r\n"
                           "\r\n";
    ASSERT_EQ(::send(client, headers, sizeof(headers) - 1, 0), static_cast<ssize_t>(sizeof(headers) - 1));
    const std::string informational = recv_until_contains(client, "\r\n\r\n");
    ASSERT_EQ(informational, "HTTP/1.1 100 Continue\r\n\r\n");

    ASSERT_TRUE(send_all(client, "hello"));
    const std::string response = recv_http_response(client);
    ::close(client);

    ASSERT_EQ(upstream_future.wait_for(3s), std::future_status::ready);
    const std::string proxied_request = upstream_future.get();
    EXPECT_NE(response.find("HTTP/1.1 200 OK\r\n"), std::string::npos) << response;
    EXPECT_NE(proxied_request.find("\r\n\r\nhello"), std::string::npos) << proxied_request;
    EXPECT_EQ(proxied_request.find("Expect:"), std::string::npos) << proxied_request;
}

TEST(LiteNginxRuntimeTest, StalledClientBodyTimesOutWith408AndClose) {
    std::promise<std::string> upstream_request;
    auto upstream_future = upstream_request.get_future();
    SingleRequestUpstream upstream("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", &upstream_request);
    ASSERT_NE(upstream.port(), 0);

    const std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);

    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;

    server {
        server_name localhost;
        location /* {
            proxy_read_timeout 200ms;
            proxy_pass http://127.0.0.1:UPSTREAM_PORT;
        }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("UPSTREAM_PORT"), sizeof("UPSTREAM_PORT") - 1,
                        std::to_string(upstream.port()));

    auto config = ConfigLoader::load_from_string(config_text, "stalled_body_timeout.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;
    auto runtime = RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;

    RuntimeHarness harness(*runtime);
    const int client = connect_client(harness.port());
    ASSERT_GE(client, 0);

    // Headers promising a body that never arrives: the proxy acquires the upstream connection
    // and sends the request head before blocking on the downstream body read.
    const char request[] = "POST /upload HTTP/1.1\r\n"
                           "Host: localhost\r\n"
                           "Content-Length: 100\r\n"
                           "\r\n";
    ASSERT_EQ(::send(client, request, sizeof(request) - 1, 0), static_cast<ssize_t>(sizeof(request) - 1));

    const std::string response = recv_http_response(client);
    EXPECT_NE(response.find("HTTP/1.1 408 Request Timeout\r\n"), std::string::npos) << response;
    EXPECT_NE(response.find("Connection: close\r\n"), std::string::npos) << response;

    // The connection must be closed instead of lingering on the unread body.
    ASSERT_TRUE(socket_readable(client, 2000ms));
    char byte = 0;
    // NOLINTNEXTLINE(clang-analyzer-unix.BlockInCriticalSection) test-side blocking helper
    EXPECT_EQ(::recv(client, &byte, 1, 0), 0);
    ::close(client);

    // The DoS premise: the upstream request head was already forwarded when the stall hit.
    ASSERT_EQ(upstream_future.wait_for(3s), std::future_status::ready);
    EXPECT_NE(upstream_future.get().find("POST /upload"), std::string::npos);
}


class LiteNginxUploadTimeoutTest : public testing::TestWithParam<bool> {};

TEST_P(LiteNginxUploadTimeoutTest, StalledUploadReturns408AndConnectionRemainsUsable) {
    const bool http3 = GetParam();
    TestPemFile cert("upload-timeout-cert", kSelfSignedCertPem);
    TestPemFile key("upload-timeout-key", kSelfSignedKeyPem);
    TestScriptFile script("upload_timeout_health", "resp.sendJson(200, {ok: true});");
    ASSERT_TRUE(cert.ok());
    ASSERT_TRUE(key.ok());
    ASSERT_TRUE(script.ok());
    std::promise<std::string> upstream_request;
    auto upstream_future = upstream_request.get_future();
    SingleRequestUpstream upstream("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", &upstream_request);
    ASSERT_NE(upstream.port(), 0);
    const auto port = reserve_loopback_port();
    ASSERT_NE(port, 0);
    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT ssl HTTP3;
    server {
        server_name localhost;
        certificate CERT_FILE;
        certificate_key KEY_FILE;
        location /health { script_file SCRIPT_FILE; }
        location /* {
            proxy_read_timeout 200ms;
            proxy_pass http://127.0.0.1:UPSTREAM_PORT;
        }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("HTTP3"), sizeof("HTTP3") - 1, http3 ? "http3" : "");
    config_text.replace(config_text.find("CERT_FILE"), sizeof("CERT_FILE") - 1, cert.path());
    config_text.replace(config_text.find("KEY_FILE"), sizeof("KEY_FILE") - 1, key.path());
    config_text.replace(config_text.find("SCRIPT_FILE"), sizeof("SCRIPT_FILE") - 1, script.path());
    config_text.replace(config_text.find("UPSTREAM_PORT"), sizeof("UPSTREAM_PORT") - 1,
                        std::to_string(upstream.port()));
    auto config = ConfigLoader::load_from_string(config_text, "upload_timeout.conf");
    ASSERT_TRUE(config) << config.error().message;
    auto runtime = RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime) << runtime.error().message;
    RuntimeHarness harness(*runtime);

    fiber::event::EventLoopGroup group(1);
    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    if (http3) {
        fiber::quic::QuicUdpEndpoint::EndpointOptions options;
        options.bind_addr = {fiber::net::IpAddress::loopback_v4(), 0};
        ASSERT_TRUE(endpoint.init(options));
    }
    group.start();
    std::promise<UploadTimeoutOutcome> done;
    auto future = done.get_future();
    fiber::async::spawn(group.at(0), [&]() {
        return http3 ? run_http3_upload_timeout_client(endpoint, harness.port(), cert.path(), done)
                     : run_http2_upload_timeout_client(group.at(0), harness.port(), done);
    });
    const auto status = future.wait_for(8s);
    UploadTimeoutOutcome out;
    if (status == std::future_status::ready) {
        out = future.get();
    }
    group.stop();
    group.join();
    ASSERT_EQ(status, std::future_status::ready);
    EXPECT_EQ(out.error, fiber::common::IoErr::None);
    EXPECT_EQ(out.status, 408);
    EXPECT_EQ(out.body, "408 Request Timeout\n");
    EXPECT_TRUE(out.complete);
    EXPECT_TRUE(out.connection_header.empty());
    EXPECT_EQ(out.followup_status, 200);
    ASSERT_EQ(upstream_future.wait_for(3s), std::future_status::ready);
    EXPECT_NE(upstream_future.get().find("POST /upload"), std::string::npos);
}

INSTANTIATE_TEST_SUITE_P(Protocols, LiteNginxUploadTimeoutTest, testing::Values(false, true),
                         [](const testing::TestParamInfo<bool> &info) { return info.param ? "Http3" : "Http2"; });

TEST(LiteNginxRuntimeTest, ProgressingClientBodyStreamsWithinReadTimeout) {
    std::promise<std::string> upstream_request;
    auto upstream_future = upstream_request.get_future();
    SingleRequestUpstream upstream("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", &upstream_request);
    ASSERT_NE(upstream.port(), 0);

    const std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);

    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;

    server {
        server_name localhost;
        location /* {
            proxy_read_timeout 300ms;
            proxy_pass http://127.0.0.1:UPSTREAM_PORT;
        }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("UPSTREAM_PORT"), sizeof("UPSTREAM_PORT") - 1,
                        std::to_string(upstream.port()));

    auto config = ConfigLoader::load_from_string(config_text, "progressing_body.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;
    auto runtime = RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;

    RuntimeHarness harness(*runtime);
    const int client = connect_client(harness.port());
    ASSERT_GE(client, 0);

    // The timeout is an idle window per read, not a total budget: a slow client that keeps
    // making progress within every 300ms window must stream to completion.
    const char request[] = "POST /upload HTTP/1.1\r\n"
                           "Host: localhost\r\n"
                           "Content-Length: 6\r\n"
                           "\r\n";
    ASSERT_EQ(::send(client, request, sizeof(request) - 1, 0), static_cast<ssize_t>(sizeof(request) - 1));
    for (const std::string_view chunk: {"ab", "cd", "ef"}) {
        std::this_thread::sleep_for(100ms);
        ASSERT_TRUE(send_all(client, chunk));
    }

    const std::string response = recv_http_response(client);
    ::close(client);

    ASSERT_EQ(upstream_future.wait_for(3s), std::future_status::ready);
    EXPECT_NE(response.find("HTTP/1.1 200 OK\r\n"), std::string::npos) << response;
    EXPECT_NE(upstream_future.get().find("\r\n\r\nabcdef"), std::string::npos);
}

TEST(LiteNginxRuntimeTest, RejectsKnownOversizedBodyBeforeContinueOrUpstreamConnect) {
    const std::uint16_t port = reserve_loopback_port();
    const std::uint16_t unavailable_upstream_port = reserve_loopback_port();
    ASSERT_NE(port, 0);
    ASSERT_NE(unavailable_upstream_port, 0);

    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;

    server {
        server_name localhost;
        location /* {
            client_max_body_size 5;
            proxy_pass http://127.0.0.1:UPSTREAM_PORT;
        }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("UPSTREAM_PORT"), sizeof("UPSTREAM_PORT") - 1,
                        std::to_string(unavailable_upstream_port));

    auto config = ConfigLoader::load_from_string(config_text, "known_oversized_body.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;
    auto runtime = RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;

    RuntimeHarness harness(*runtime);
    const int client = connect_client(harness.port());
    ASSERT_GE(client, 0);

    const char request[] = "POST /upload HTTP/1.1\r\n"
                           "Host: localhost\r\n"
                           "Expect: 100-continue\r\n"
                           "Content-Length: 6\r\n"
                           "\r\n";
    ASSERT_EQ(::send(client, request, sizeof(request) - 1, 0), static_cast<ssize_t>(sizeof(request) - 1));

    const std::string response = recv_http_response(client);
    ::close(client);

    EXPECT_NE(response.find("HTTP/1.1 413 Payload Too Large\r\n"), std::string::npos) << response;
    EXPECT_NE(response.find("Connection: close\r\n"), std::string::npos) << response;
    EXPECT_EQ(response.find("100 Continue"), std::string::npos) << response;
    EXPECT_EQ(response.find("502 Bad Gateway"), std::string::npos) << response;
}

TEST(LiteNginxRuntimeTest, RejectsOversizedChunkedProxyBodyIncrementally) {
    std::promise<std::string> upstream_request;
    auto upstream_future = upstream_request.get_future();
    SingleRequestUpstream upstream("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", &upstream_request);
    ASSERT_NE(upstream.port(), 0);

    const std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);
    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;
    server {
        server_name localhost;
        location /* {
            client_max_body_size 5;
            proxy_pass http://127.0.0.1:UPSTREAM_PORT;
        }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("UPSTREAM_PORT"), sizeof("UPSTREAM_PORT") - 1,
                        std::to_string(upstream.port()));

    auto config = ConfigLoader::load_from_string(config_text, "chunked_oversized_body.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;
    auto runtime = RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;

    RuntimeHarness harness(*runtime);
    const int client = connect_client(harness.port());
    ASSERT_GE(client, 0);
    const char request[] = "POST /upload HTTP/1.1\r\n"
                           "Host: localhost\r\n"
                           "Transfer-Encoding: chunked\r\n"
                           "Connection: close\r\n"
                           "\r\n"
                           "6\r\nabcdef\r\n"
                           "0\r\n\r\n";
    ASSERT_EQ(::send(client, request, sizeof(request) - 1, 0), static_cast<ssize_t>(sizeof(request) - 1));

    const std::string response = recv_http_response(client);
    ::close(client);

    ASSERT_EQ(upstream_future.wait_for(3s), std::future_status::ready);
    const std::string proxied_request = upstream_future.get();
    EXPECT_NE(response.find("HTTP/1.1 413 Payload Too Large\r\n"), std::string::npos) << response;
    EXPECT_EQ(response.find("HTTP/1.1 200 OK\r\n"), std::string::npos) << response;
    EXPECT_EQ(proxied_request.find("Expect:"), std::string::npos) << proxied_request;
}

TEST(LiteNginxRuntimeTest, SuppressesOverriddenAndConnectionDeclaredRequestHeaders) {
    std::promise<std::string> upstream_request;
    auto upstream_future = upstream_request.get_future();
    SingleRequestUpstream upstream("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: text/plain\r\n\r\nok",
                                   &upstream_request);
    ASSERT_NE(upstream.port(), 0);

    std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);

    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;

    server {
        server_name localhost;
        location /* {
            proxy_pass http://127.0.0.1:UPSTREAM_PORT;
            proxy_set_header Host backend.internal;
            proxy_set_header X-Test replaced;
        }
    }
}
)";
    std::size_t marker = config_text.find("LISTEN_PORT");
    ASSERT_NE(marker, std::string::npos);
    config_text.replace(marker, sizeof("LISTEN_PORT") - 1, std::to_string(port));

    marker = config_text.find("UPSTREAM_PORT");
    ASSERT_NE(marker, std::string::npos);
    config_text.replace(marker, sizeof("UPSTREAM_PORT") - 1, std::to_string(upstream.port()));

    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(config_text, "runtime_skip_headers.conf");
    ASSERT_TRUE(config.has_value());

    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;

    RuntimeHarness harness(*runtime);

    int client = connect_client(harness.port());
    ASSERT_GE(client, 0);

    const char request[] = "GET / HTTP/1.1\r\n"
                           "Host: localhost\r\n"
                           "Connection: close, x-hop\r\n"
                           "X-Hop: drop-me\r\n"
                           "X-Test: original\r\n"
                           "X-Preserve: keep-me\r\n"
                           "\r\n";
    ASSERT_EQ(::send(client, request, sizeof(request) - 1, 0), static_cast<ssize_t>(sizeof(request) - 1));

    std::string response = recv_http_response(client);
    ::close(client);

    ASSERT_EQ(upstream_future.wait_for(3s), std::future_status::ready);
    std::string proxied_request = upstream_future.get();

    EXPECT_NE(response.find("HTTP/1.1 200 OK\r\n"), std::string::npos);
    EXPECT_NE(proxied_request.find("Host: backend.internal\r\n"), std::string::npos);
    EXPECT_NE(proxied_request.find("X-Test: replaced\r\n"), std::string::npos);
    EXPECT_NE(proxied_request.find("X-Preserve: keep-me\r\n"), std::string::npos);
    EXPECT_EQ(proxied_request.find("Host: localhost\r\n"), std::string::npos);
    EXPECT_EQ(proxied_request.find("Connection: close"), std::string::npos);
    EXPECT_EQ(proxied_request.find("X-Hop: drop-me\r\n"), std::string::npos);
    EXPECT_EQ(proxied_request.find("X-Test: original\r\n"), std::string::npos);
}

TEST(LiteNginxRuntimeTest, RoutesNamedUpstreamAndSelectsServerByHost) {
    std::promise<std::string> api_request;
    auto api_future = api_request.get_future();
    SingleRequestUpstream api_upstream("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Type: text/plain\r\n\r\napi",
                                       &api_request);
    ASSERT_NE(api_upstream.port(), 0);

    std::promise<std::string> other_request;
    auto other_future = other_request.get_future();
    SingleRequestUpstream other_upstream(
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Type: text/plain\r\n\r\nother", &other_request);
    ASSERT_NE(other_upstream.port(), 0);

    std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);

    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;

    upstream backend {
        server 127.0.0.1:API_UPSTREAM_PORT;
    }

    server {
        server_name api.local;
        location /files/*tail {
            proxy_pass upstream://backend;
        }
    }

    server {
        server_name other.local;
        location /* {
            proxy_pass http://127.0.0.1:OTHER_UPSTREAM_PORT;
        }
    }
}
)";
    std::size_t marker = config_text.find("LISTEN_PORT");
    ASSERT_NE(marker, std::string::npos);
    config_text.replace(marker, sizeof("LISTEN_PORT") - 1, std::to_string(port));

    marker = config_text.find("API_UPSTREAM_PORT");
    ASSERT_NE(marker, std::string::npos);
    config_text.replace(marker, sizeof("API_UPSTREAM_PORT") - 1, std::to_string(api_upstream.port()));

    marker = config_text.find("OTHER_UPSTREAM_PORT");
    ASSERT_NE(marker, std::string::npos);
    config_text.replace(marker, sizeof("OTHER_UPSTREAM_PORT") - 1, std::to_string(other_upstream.port()));

    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(config_text, "runtime_named_upstream.conf");
    ASSERT_TRUE(config.has_value());

    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;

    RuntimeHarness harness(*runtime);

    int client = connect_client(harness.port());
    ASSERT_GE(client, 0);
    const char api_request_text[] = "GET /files/a/b HTTP/1.1\r\nHost: api.local\r\nConnection: close\r\n\r\n";
    ASSERT_EQ(::send(client, api_request_text, sizeof(api_request_text) - 1, 0),
              static_cast<ssize_t>(sizeof(api_request_text) - 1));
    std::string api_response = recv_http_response(client);
    ::close(client);

    client = connect_client(harness.port());
    ASSERT_GE(client, 0);
    const char other_request_text[] = "GET /whatever HTTP/1.1\r\nHost: other.local\r\nConnection: close\r\n\r\n";
    ASSERT_EQ(::send(client, other_request_text, sizeof(other_request_text) - 1, 0),
              static_cast<ssize_t>(sizeof(other_request_text) - 1));
    std::string other_response = recv_http_response(client);
    ::close(client);

    ASSERT_EQ(api_future.wait_for(3s), std::future_status::ready);
    ASSERT_EQ(other_future.wait_for(3s), std::future_status::ready);
    std::string proxied_api_request = api_future.get();
    std::string proxied_other_request = other_future.get();

    EXPECT_NE(api_response.find("HTTP/1.1 200 OK\r\n"), std::string::npos);
    EXPECT_NE(api_response.find("api"), std::string::npos);
    EXPECT_NE(other_response.find("HTTP/1.1 200 OK\r\n"), std::string::npos);
    EXPECT_NE(other_response.find("other"), std::string::npos);
    EXPECT_NE(proxied_api_request.find("GET /files/a/b HTTP/1.1\r\n"), std::string::npos);
    EXPECT_NE(proxied_other_request.find("GET /whatever HTTP/1.1\r\n"), std::string::npos);
}

TEST(LiteNginxRuntimeTest, Returns404WhenNoRouteMatches) {
    std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);

    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:PORT;

    server {
        server_name localhost;
        location /api/:id {
            proxy_pass http://127.0.0.1:9001;
        }
    }
}
)";
    std::size_t marker = config_text.find("PORT");
    ASSERT_NE(marker, std::string::npos);
    config_text.replace(marker, 4, std::to_string(port));

    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(config_text, "runtime_404.conf");
    ASSERT_TRUE(config.has_value());

    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;

    RuntimeHarness harness(*runtime);

    int client = connect_client(harness.port());
    ASSERT_GE(client, 0);

    const char request[] = "GET /miss HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    ASSERT_EQ(::send(client, request, sizeof(request) - 1, 0), static_cast<ssize_t>(sizeof(request) - 1));

    std::string response = recv_http_response(client);
    ::close(client);

    EXPECT_NE(response.find("HTTP/1.1 404 Not Found\r\n"), std::string::npos);
    EXPECT_NE(response.find("404 Not Found\n"), std::string::npos);
}

TEST(LiteNginxRuntimeTest, WritesStructuredAccessLogForCompletedRequest) {
    TestLoggingScope logging_scope;
    TestLogFile access_file;
    ASSERT_TRUE(access_file.valid());
    const std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);

    std::string config_text = R"(
logging {
    appender access_file {
        type file;
        path ACCESS_PATH;
        min_level info;
        max_level info;
    }
    logger lite_nginx.access {
        level info;
        appender access_file;
        additive off;
    }
    root_logger {
        level warn;
        appender access_file;
    }
}
http {
    listen 127.0.0.1:PORT;
    access_log lite_nginx.access "request_id=${$access.request_id} remote_addr=\"${$conn.remote_addr}\" remote_port=${$conn.remote_port} method=\"${$req.method}\" path=\"${$req.path}\" protocol=${$conn.http_version} scheme=${$conn.scheme} tls=${$conn.tls} server=\"${$access.server}\" location=\"${$access.location}\" status=${$access.status} body_bytes_sent=${$access.body_bytes_sent} request_time_us=${$access.request_time_us} outcome=${$access.outcome} gzip_status=${$gzip.status} gzip_used=${$gzip.used} gzip_input_bytes=${$gzip.input_bytes} gzip_output_bytes=${$gzip.output_bytes} gzip_ratio=${$gzip.ratio}";
    server {
        server_name localhost;
        location /api/:id { proxy_pass http://127.0.0.1:9001; }
    }
}
)";
    std::size_t marker = config_text.find("ACCESS_PATH");
    ASSERT_NE(marker, std::string::npos);
    config_text.replace(marker, sizeof("ACCESS_PATH") - 1, access_file.path());
    marker = config_text.find("PORT");
    ASSERT_NE(marker, std::string::npos);
    config_text.replace(marker, sizeof("PORT") - 1, std::to_string(port));

    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(config_text, "access_runtime.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;
    auto log_config = fiber::lite_nginx::logging::LoggingBuilder::build(*config);
    ASSERT_TRUE(log_config.has_value()) << log_config.error().message;
    auto initialized = fiber::log::LoggerManager::global().initialize(std::move(*log_config));
    ASSERT_TRUE(initialized.has_value()) << initialized.error().message;
    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;

    {
        RuntimeHarness harness(*runtime);
        int client = connect_client(harness.port());
        ASSERT_GE(client, 0);
        const char request[] = "GET /miss?secret=hidden HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        ASSERT_EQ(::send(client, request, sizeof(request) - 1, 0), static_cast<ssize_t>(sizeof(request) - 1));
        std::string response = recv_http_response(client);
        ::close(client);
        EXPECT_NE(response.find("HTTP/1.1 404 Not Found\r\n"), std::string::npos);
    }

    const std::string access = access_file.read();
    EXPECT_NE(access.find("lite_nginx.access"), std::string::npos);
    EXPECT_NE(access.find("remote_addr=\"127.0.0.1\""), std::string::npos);
    EXPECT_NE(access.find("method=\"GET\""), std::string::npos);
    EXPECT_NE(access.find("path=\"/miss\""), std::string::npos);
    EXPECT_EQ(access.find("secret=hidden"), std::string::npos);
    EXPECT_NE(access.find("protocol=HTTP/1.1"), std::string::npos);
    EXPECT_NE(access.find("scheme=http"), std::string::npos);
    EXPECT_NE(access.find("tls=false"), std::string::npos);
    EXPECT_NE(access.find("server=\"localhost\""), std::string::npos);
    EXPECT_NE(access.find("location=\"null\""), std::string::npos);
    EXPECT_NE(access.find("status=404"), std::string::npos);
    EXPECT_NE(access.find("body_bytes_sent=14"), std::string::npos);
    EXPECT_NE(access.find("outcome=ok"), std::string::npos);
    EXPECT_NE(access.find("gzip_status=off"), std::string::npos);
    EXPECT_NE(access.find("gzip_used=false"), std::string::npos);
    EXPECT_NE(access.find("gzip_input_bytes=0"), std::string::npos);
    EXPECT_NE(access.find("gzip_output_bytes=0"), std::string::npos);
    EXPECT_NE(access.find("gzip_ratio=null"), std::string::npos);
}

TEST(LiteNginxRuntimeTest, ReusesNamedUpstreamConnectionsWithKeepalive) {
    std::promise<std::string> first_upstream_request;
    std::promise<std::string> second_upstream_request;
    auto first_future = first_upstream_request.get_future();
    auto second_future = second_upstream_request.get_future();
    KeepAliveUpstream upstream(
            {
                    "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Type: text/plain\r\nConnection: "
                    "keep-alive\r\n\r\nfirst",
                    "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nContent-Type: text/plain\r\nConnection: "
                    "keep-alive\r\n\r\nsecond",
            },
            {&first_upstream_request, &second_upstream_request});
    ASSERT_NE(upstream.port(), 0);

    std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);

    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;

    upstream backend {
        server 127.0.0.1:UPSTREAM_PORT;
    }

    connection_pool {
        keepalive_size 2;
        keepalive_timeout 30s;
    }

    server {
        server_name localhost;
        location /* {
            proxy_pass upstream://backend;
        }
    }
}
)";
    std::size_t marker = config_text.find("LISTEN_PORT");
    ASSERT_NE(marker, std::string::npos);
    config_text.replace(marker, sizeof("LISTEN_PORT") - 1, std::to_string(port));

    marker = config_text.find("UPSTREAM_PORT");
    ASSERT_NE(marker, std::string::npos);
    config_text.replace(marker, sizeof("UPSTREAM_PORT") - 1, std::to_string(upstream.port()));

    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(config_text, "runtime_keepalive.conf");
    ASSERT_TRUE(config.has_value());

    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;

    RuntimeHarness harness(*runtime);

    int client = connect_client(harness.port());
    ASSERT_GE(client, 0);
    const char first_request[] = "GET /first HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    ASSERT_EQ(::send(client, first_request, sizeof(first_request) - 1, 0),
              static_cast<ssize_t>(sizeof(first_request) - 1));
    std::string first_response = recv_http_response(client);
    ::close(client);

    client = connect_client(harness.port());
    ASSERT_GE(client, 0);
    const char second_request[] = "GET /second HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    ASSERT_EQ(::send(client, second_request, sizeof(second_request) - 1, 0),
              static_cast<ssize_t>(sizeof(second_request) - 1));
    std::string second_response = recv_http_response(client);
    ::close(client);

    ASSERT_EQ(first_future.wait_for(3s), std::future_status::ready);
    ASSERT_EQ(second_future.wait_for(3s), std::future_status::ready);
    std::string first_proxied_request = first_future.get();
    std::string second_proxied_request = second_future.get();

    EXPECT_NE(first_response.find("HTTP/1.1 200 OK\r\n"), std::string::npos);
    EXPECT_NE(first_response.find("first"), std::string::npos);
    EXPECT_NE(second_response.find("HTTP/1.1 200 OK\r\n"), std::string::npos);
    EXPECT_NE(second_response.find("second"), std::string::npos);
    EXPECT_NE(first_proxied_request.find("GET /first HTTP/1.1\r\n"), std::string::npos);
    EXPECT_NE(second_proxied_request.find("GET /second HTTP/1.1\r\n"), std::string::npos);
    EXPECT_EQ(upstream.accept_count(), 1);
}

TEST(LiteNginxRuntimeTest, ProxiesToHttpsUpstreamOverTls) {
    TlsSingleRequestUpstream upstream;
    ASSERT_NE(upstream.port(), 0);
    StubNameserver nameserver;
    ASSERT_NE(nameserver.port(), 0);

    std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);

    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;

    upstream backend {
        server https://backend.test:UPSTREAM_PORT;
    }

    server {
        server_name localhost;
        location /* {
            proxy_pass upstream://backend;
        }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("UPSTREAM_PORT"), sizeof("UPSTREAM_PORT") - 1,
                        std::to_string(upstream.port()));

    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(config_text, "https_upstream.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;
    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;
    ASSERT_EQ(runtime->upstreams.size(), 1U);
    ASSERT_EQ(runtime->upstreams[0].peers.size(), 1U);
    const auto &key = runtime->upstreams[0].peers[0].connection_key;
    ASSERT_TRUE(key.has_value());
    // NOLINTBEGIN(bugprone-unchecked-optional-access) ASSERT_TRUE guard is opaque to the checker
    EXPECT_EQ(key->host(), "backend.test");
    EXPECT_EQ(key->scheme(), fiber::http::HttpConnectionGroupKey::Scheme::Https);
    EXPECT_FALSE(key->has_ip());
    // NOLINTEND(bugprone-unchecked-optional-access)

    RuntimeHarness harness(*runtime, nameserver.resolver_config());
    int client = connect_client(harness.port());
    ASSERT_GE(client, 0);
    const char request[] = "GET /secure HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    ASSERT_EQ(::send(client, request, sizeof(request) - 1, 0), static_cast<ssize_t>(sizeof(request) - 1));
    std::string response = recv_http_response(client);
    ::close(client);

    EXPECT_NE(response.find("HTTP/1.1 200 OK\r\n"), std::string::npos) << response;
    EXPECT_NE(response.find("\r\n\r\nsecure"), std::string::npos) << response;
    EXPECT_GE(nameserver.query_count(), 1U);
    EXPECT_EQ(upstream.server_name(), "backend.test");
    // Named upstreams keep the upstream name as the default Host.
    EXPECT_EQ(upstream.host_header(), "backend");
}

TEST(LiteNginxRuntimeTest, RejectsHttpsIpLiteralUpstreamServer) {
    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(R"(
worker_processes 1;
http {
    listen 127.0.0.1:18080;
    upstream backend {
        server https://127.0.0.1:18443;
    }
    server {
        server_name localhost;
        location /* { proxy_pass upstream://backend; }
    }
}
)",
                                                                            "https_literal_upstream.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;
    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_FALSE(runtime.has_value());
    EXPECT_NE(runtime.error().message.find("IP literal"), std::string::npos) << runtime.error().message;
    EXPECT_EQ(runtime.error().location.line, 6U);
}

TEST(LiteNginxRuntimeTest, ProxiesDirectHttpsTargetOverTls) {
    TlsSingleRequestUpstream upstream;
    ASSERT_NE(upstream.port(), 0);
    StubNameserver nameserver;
    ASSERT_NE(nameserver.port(), 0);

    std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);
    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;
    server {
        server_name localhost;
        location /* {
            proxy_pass https://backend.test:UPSTREAM_PORT;
        }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("UPSTREAM_PORT"), sizeof("UPSTREAM_PORT") - 1,
                        std::to_string(upstream.port()));

    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(config_text, "direct_https_upstream.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;
    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;

    RuntimeHarness harness(*runtime, nameserver.resolver_config());
    int client = connect_client(harness.port());
    ASSERT_GE(client, 0);
    static constexpr std::string_view kRequest = "GET /secure HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    ASSERT_TRUE(send_all(client, kRequest));
    const std::string response = recv_http_response(client);
    ::close(client);

    EXPECT_NE(response.find("HTTP/1.1 200 OK\r\n"), std::string::npos) << response;
    EXPECT_NE(response.find("\r\n\r\nsecure"), std::string::npos) << response;
    EXPECT_GE(nameserver.query_count(), 1U);
    EXPECT_EQ(upstream.server_name(), "backend.test");
    // A direct target's default Host is the proxy_pass host.
    EXPECT_EQ(upstream.host_header(), "backend.test");
}

TEST(LiteNginxRuntimeTest, RejectsHttpsIpLiteralDirectTarget) {
    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(R"(
worker_processes 1;
http {
    listen 127.0.0.1:18080;
    server {
        server_name localhost;
        location /* {
            proxy_pass https://127.0.0.1:18443;
        }
    }
}
)",
                                                                            "https_literal_direct.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;
    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_FALSE(runtime.has_value());
    EXPECT_NE(runtime.error().message.find("IP literal"), std::string::npos) << runtime.error().message;
    EXPECT_EQ(runtime.error().location.line, 8U);
}

TEST(LiteNginxRuntimeTest, ReusesConnectionsWithStealOff) {
    std::promise<std::string> first_upstream_request;
    std::promise<std::string> second_upstream_request;
    auto first_future = first_upstream_request.get_future();
    auto second_future = second_upstream_request.get_future();
    KeepAliveUpstream upstream(
            {
                    "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Type: text/plain\r\nConnection: "
                    "keep-alive\r\n\r\nfirst",
                    "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nContent-Type: text/plain\r\nConnection: "
                    "keep-alive\r\n\r\nsecond",
            },
            {&first_upstream_request, &second_upstream_request});
    ASSERT_NE(upstream.port(), 0);

    std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);

    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;

    upstream backend {
        server 127.0.0.1:UPSTREAM_PORT;
    }

    connection_pool {
        keepalive_size 2;
        keepalive_timeout 30s;
        steal off;
    }

    server {
        server_name localhost;
        location /* {
            proxy_pass upstream://backend;
        }
    }
}
)";
    std::size_t marker = config_text.find("LISTEN_PORT");
    ASSERT_NE(marker, std::string::npos);
    config_text.replace(marker, sizeof("LISTEN_PORT") - 1, std::to_string(port));

    marker = config_text.find("UPSTREAM_PORT");
    ASSERT_NE(marker, std::string::npos);
    config_text.replace(marker, sizeof("UPSTREAM_PORT") - 1, std::to_string(upstream.port()));

    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(config_text, "runtime_steal_off.conf");
    ASSERT_TRUE(config.has_value());

    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;
    EXPECT_FALSE(runtime->connection_pool.steal);

    RuntimeHarness harness(*runtime);

    int client = connect_client(harness.port());
    ASSERT_GE(client, 0);
    const char first_request[] = "GET /first HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    ASSERT_EQ(::send(client, first_request, sizeof(first_request) - 1, 0),
              static_cast<ssize_t>(sizeof(first_request) - 1));
    std::string first_response = recv_http_response(client);
    ::close(client);

    client = connect_client(harness.port());
    ASSERT_GE(client, 0);
    const char second_request[] = "GET /second HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    ASSERT_EQ(::send(client, second_request, sizeof(second_request) - 1, 0),
              static_cast<ssize_t>(sizeof(second_request) - 1));
    std::string second_response = recv_http_response(client);
    ::close(client);

    ASSERT_EQ(first_future.wait_for(3s), std::future_status::ready);
    ASSERT_EQ(second_future.wait_for(3s), std::future_status::ready);
    first_future.get();
    second_future.get();

    EXPECT_NE(first_response.find("HTTP/1.1 200 OK\r\n"), std::string::npos);
    EXPECT_NE(second_response.find("HTTP/1.1 200 OK\r\n"), std::string::npos);
    EXPECT_EQ(upstream.accept_count(), 1);
}

TEST(LiteNginxRuntimeTest, PropagatesConnectionPoolSizingToRuntime) {
    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:8080;

    connection_pool {
        keepalive_size 4;
        keepalive_timeout 30s;
        max_idle_total 128;
        initial_group_capacity 8;
    }

    server {
        server_name localhost;
        location /* {
            proxy_pass http://127.0.0.1:9001;
        }
    }
}
)";
    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(config_text, "runtime_sizing.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;

    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;
    EXPECT_EQ(runtime->connection_pool.keepalive_size, 4U);
    EXPECT_EQ(runtime->connection_pool.max_idle_total, 128U);
    EXPECT_EQ(runtime->connection_pool.initial_group_capacity, 8U);
}

TEST(LiteNginxRuntimeTest, PoolsDirectProxyPassTargetsByDefault) {
    std::promise<std::string> first_upstream_request;
    std::promise<std::string> second_upstream_request;
    auto first_future = first_upstream_request.get_future();
    auto second_future = second_upstream_request.get_future();
    KeepAliveUpstream upstream(
            {
                    "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Type: text/plain\r\nConnection: "
                    "keep-alive\r\n\r\nfirst",
                    "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nContent-Type: text/plain\r\nConnection: "
                    "keep-alive\r\n\r\nsecond",
            },
            {&first_upstream_request, &second_upstream_request});
    ASSERT_NE(upstream.port(), 0);

    std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);

    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;

    server {
        server_name localhost;
        location /* {
            proxy_pass http://127.0.0.1:UPSTREAM_PORT;
        }
    }
}
)";
    std::size_t marker = config_text.find("LISTEN_PORT");
    ASSERT_NE(marker, std::string::npos);
    config_text.replace(marker, sizeof("LISTEN_PORT") - 1, std::to_string(port));

    marker = config_text.find("UPSTREAM_PORT");
    ASSERT_NE(marker, std::string::npos);
    config_text.replace(marker, sizeof("UPSTREAM_PORT") - 1, std::to_string(upstream.port()));

    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(config_text, "runtime_direct_short.conf");
    ASSERT_TRUE(config.has_value());

    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;

    RuntimeHarness harness(*runtime);

    int client = connect_client(harness.port());
    ASSERT_GE(client, 0);
    const char first_request[] = "GET /first HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    ASSERT_EQ(::send(client, first_request, sizeof(first_request) - 1, 0),
              static_cast<ssize_t>(sizeof(first_request) - 1));
    std::string first_response = recv_http_response(client);
    ::close(client);

    client = connect_client(harness.port());
    ASSERT_GE(client, 0);
    const char second_request[] = "GET /second HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    ASSERT_EQ(::send(client, second_request, sizeof(second_request) - 1, 0),
              static_cast<ssize_t>(sizeof(second_request) - 1));
    std::string second_response = recv_http_response(client);
    ::close(client);

    ASSERT_EQ(first_future.wait_for(3s), std::future_status::ready);
    ASSERT_EQ(second_future.wait_for(3s), std::future_status::ready);

    EXPECT_NE(first_response.find("HTTP/1.1 200 OK\r\n"), std::string::npos);
    EXPECT_NE(second_response.find("HTTP/1.1 200 OK\r\n"), std::string::npos);
    EXPECT_EQ(upstream.accept_count(), 1);
}

TEST(LiteNginxRuntimeTest, ReuseConnectionOffBypassesPoolForDirectTargets) {
    std::promise<std::string> first_upstream_request;
    std::promise<std::string> second_upstream_request;
    auto first_future = first_upstream_request.get_future();
    auto second_future = second_upstream_request.get_future();
    KeepAliveUpstream upstream(
            {
                    "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Type: text/plain\r\nConnection: "
                    "keep-alive\r\n\r\nfirst",
                    "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nContent-Type: text/plain\r\nConnection: "
                    "keep-alive\r\n\r\nsecond",
            },
            {&first_upstream_request, &second_upstream_request});
    ASSERT_NE(upstream.port(), 0);

    std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);

    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;

    server {
        server_name localhost;
        location /* {
            proxy_pass http://127.0.0.1:UPSTREAM_PORT;
            reuse_connection off;
        }
    }
}
)";
    std::size_t marker = config_text.find("LISTEN_PORT");
    ASSERT_NE(marker, std::string::npos);
    config_text.replace(marker, sizeof("LISTEN_PORT") - 1, std::to_string(port));

    marker = config_text.find("UPSTREAM_PORT");
    ASSERT_NE(marker, std::string::npos);
    config_text.replace(marker, sizeof("UPSTREAM_PORT") - 1, std::to_string(upstream.port()));

    auto config =
            fiber::lite_nginx::config::ConfigLoader::load_from_string(config_text, "runtime_direct_no_reuse.conf");
    ASSERT_TRUE(config.has_value());

    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;
    EXPECT_FALSE(runtime->servers[0].locations[0].reuse_connection);

    RuntimeHarness harness(*runtime);

    int client = connect_client(harness.port());
    ASSERT_GE(client, 0);
    const char first_request[] = "GET /first HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    ASSERT_EQ(::send(client, first_request, sizeof(first_request) - 1, 0),
              static_cast<ssize_t>(sizeof(first_request) - 1));
    std::string first_response = recv_http_response(client);
    ::close(client);

    client = connect_client(harness.port());
    ASSERT_GE(client, 0);
    const char second_request[] = "GET /second HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    ASSERT_EQ(::send(client, second_request, sizeof(second_request) - 1, 0),
              static_cast<ssize_t>(sizeof(second_request) - 1));
    std::string second_response = recv_http_response(client);
    ::close(client);

    ASSERT_EQ(first_future.wait_for(3s), std::future_status::ready);
    ASSERT_EQ(second_future.wait_for(3s), std::future_status::ready);

    const std::string first_proxy_request = first_future.get();
    const std::string second_proxy_request = second_future.get();
    EXPECT_NE(first_response.find("HTTP/1.1 200 OK\r\n"), std::string::npos);
    EXPECT_NE(second_response.find("HTTP/1.1 200 OK\r\n"), std::string::npos);
    EXPECT_NE(first_proxy_request.find("Connection: close\r\n"), std::string::npos);
    EXPECT_NE(second_proxy_request.find("Connection: close\r\n"), std::string::npos);
    EXPECT_EQ(upstream.accept_count(), 2);
}

TEST(LiteNginxRuntimeTest, StealsNamedUpstreamConnectionsAcrossWorkersWhenEnabled) {
    std::promise<std::string> first_upstream_request;
    std::promise<std::string> second_upstream_request;
    auto first_future = first_upstream_request.get_future();
    auto second_future = second_upstream_request.get_future();
    KeepAliveUpstream upstream(
            {
                    "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Type: text/plain\r\nConnection: "
                    "keep-alive\r\n\r\nfirst",
                    "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nContent-Type: text/plain\r\nConnection: "
                    "keep-alive\r\n\r\nsecond",
            },
            {&first_upstream_request, &second_upstream_request});
    ASSERT_NE(upstream.port(), 0);

    std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);

    std::string config_text = R"(
worker_processes 2;
http {
    listen 127.0.0.1:LISTEN_PORT;

    upstream backend {
        server 127.0.0.1:UPSTREAM_PORT;
    }

    connection_pool {
        keepalive_size 2;
        keepalive_timeout 30s;
    }

    server {
        server_name localhost;
        location /* {
            proxy_pass upstream://backend;
        }
    }
}
)";
    std::size_t marker = config_text.find("LISTEN_PORT");
    ASSERT_NE(marker, std::string::npos);
    config_text.replace(marker, sizeof("LISTEN_PORT") - 1, std::to_string(port));

    marker = config_text.find("UPSTREAM_PORT");
    ASSERT_NE(marker, std::string::npos);
    config_text.replace(marker, sizeof("UPSTREAM_PORT") - 1, std::to_string(upstream.port()));

    auto config =
            fiber::lite_nginx::config::ConfigLoader::load_from_string(config_text, "runtime_stealable_keepalive.conf");
    ASSERT_TRUE(config.has_value());

    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;

    RuntimeHarness harness(*runtime);

    int client = connect_client(harness.port());
    ASSERT_GE(client, 0);
    const char first_request[] = "GET /first HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    ASSERT_EQ(::send(client, first_request, sizeof(first_request) - 1, 0),
              static_cast<ssize_t>(sizeof(first_request) - 1));
    std::string first_response = recv_http_response(client);
    ::close(client);

    client = connect_client(harness.port());
    ASSERT_GE(client, 0);
    const char second_request[] = "GET /second HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    ASSERT_EQ(::send(client, second_request, sizeof(second_request) - 1, 0),
              static_cast<ssize_t>(sizeof(second_request) - 1));
    std::string second_response = recv_http_response(client);
    ::close(client);

    ASSERT_EQ(first_future.wait_for(3s), std::future_status::ready);
    ASSERT_EQ(second_future.wait_for(3s), std::future_status::ready);

    EXPECT_NE(first_response.find("HTTP/1.1 200 OK\r\n"), std::string::npos);
    EXPECT_NE(second_response.find("HTTP/1.1 200 OK\r\n"), std::string::npos);
    EXPECT_EQ(upstream.accept_count(), 1);
}

TEST(LiteNginxRuntimeTest, AppliesInheritedGzipToScriptResponse) {
    TestScriptFile script("gzip_script",
                          "resp.sendJson(200, {message: \"lite-nginx gzip runtime response response response\"});");
    ASSERT_TRUE(script.ok());

    const std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);
    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;
    gzip on;
    gzip_types application/json;
    gzip_min_length 1;
    gzip_comp_level 2;

    server {
        server_name localhost;
        location /* {
            script_file SCRIPT_PATH;
        }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("SCRIPT_PATH"), sizeof("SCRIPT_PATH") - 1, script.path());

    auto config = ConfigLoader::load_from_string(config_text, "gzip_runtime.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;
    auto runtime = RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;
    const auto &gzip = runtime->servers[0].locations[0].gzip;
    EXPECT_TRUE(gzip.enabled);
    EXPECT_EQ(gzip.compression_level, 2);
    EXPECT_EQ(gzip.min_length, 1U);

    RuntimeHarness harness(*runtime);
    const int client = connect_client(harness.port());
    ASSERT_GE(client, 0);
    static constexpr std::string_view kRequest = "GET /script HTTP/1.1\r\n"
                                                 "Host: localhost\r\n"
                                                 "Accept-Encoding: gzip\r\n"
                                                 "Connection: close\r\n\r\n";
    ASSERT_TRUE(send_all(client, kRequest));
    const std::string response = recv_until_close(client);
    ::close(client);

    EXPECT_NE(response.find("HTTP/1.1 200 OK\r\n"), std::string::npos) << response;
    EXPECT_NE(response.find("Content-Encoding: gzip\r\n"), std::string::npos) << response;
    EXPECT_NE(response.find("Transfer-Encoding: chunked\r\n"), std::string::npos) << response;
    EXPECT_EQ(response.find("Content-Length:"), std::string::npos) << response;
    EXPECT_NE(response.find("Vary: Accept-Encoding\r\n"), std::string::npos) << response;
    const std::string compressed = decode_chunked_body(response);
    ASSERT_FALSE(compressed.empty());
    const std::string decoded = gunzip_body(compressed);
    EXPECT_NE(decoded.find("\"message\":\"lite-nginx gzip runtime response response response\""), std::string::npos)
            << decoded;
}

TEST(LiteNginxRuntimeTest, CompressesScriptResponseOverHttp2) {
    TestPemFile cert("gzip-h2-cert", kSelfSignedCertPem);
    TestPemFile key("gzip-h2-key", kSelfSignedKeyPem);
    TestScriptFile script("gzip_h2_script",
                          "resp.sendJson(200, {message: \"lite-nginx HTTP/2 gzip response response\"});");
    ASSERT_TRUE(cert.ok());
    ASSERT_TRUE(key.ok());
    ASSERT_TRUE(script.ok());

    const std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);
    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT ssl;
    gzip on;
    gzip_types application/json;
    gzip_min_length 1;

    server {
        server_name localhost;
        certificate CERT_FILE;
        certificate_key KEY_FILE;
        location /* { script_file SCRIPT_PATH; }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("CERT_FILE"), sizeof("CERT_FILE") - 1, cert.path());
    config_text.replace(config_text.find("KEY_FILE"), sizeof("KEY_FILE") - 1, key.path());
    config_text.replace(config_text.find("SCRIPT_PATH"), sizeof("SCRIPT_PATH") - 1, script.path());

    auto config = ConfigLoader::load_from_string(config_text, "gzip_h2_runtime.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;
    auto runtime = RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;
    RuntimeHarness harness(*runtime);

    fiber::event::EventLoopGroup client_group(1);
    client_group.start();
    std::promise<Http2GzipOutcome> client_promise;
    auto client_future = client_promise.get_future();
    fiber::async::spawn(client_group.at(0),
                        [&]() { return run_http2_gzip_client(&client_group.at(0), harness.port(), &client_promise); });

    const std::future_status client_status = client_future.wait_for(5s);
    Http2GzipOutcome outcome;
    if (client_status == std::future_status::ready) {
        outcome = client_future.get();
    }
    client_group.stop();
    client_group.join();

    ASSERT_EQ(client_status, std::future_status::ready);
    EXPECT_EQ(outcome.error, fiber::common::IoErr::None);
    EXPECT_EQ(outcome.status_code, 200);
    EXPECT_EQ(outcome.content_encoding, "gzip");
    EXPECT_TRUE(outcome.content_length.empty());
    EXPECT_TRUE(outcome.body_complete);
    const std::string decoded = gunzip_body(outcome.body);
    EXPECT_NE(decoded.find("\"message\":\"lite-nginx HTTP/2 gzip response response\""), std::string::npos) << decoded;
}

TEST(LiteNginxRuntimeTest, GzipWriterUsesNativeHttp3StreamCompletion) {
    TestPemFile cert("gzip-h3-cert", kSelfSignedCertPem);
    TestPemFile key("gzip-h3-key", kSelfSignedKeyPem);
    ASSERT_TRUE(cert.ok());
    ASSERT_TRUE(key.ok());

    static constexpr std::string_view kBody = "lite-nginx HTTP/3 gzip response lite-nginx HTTP/3 gzip response";
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::net::TlsCredentialOptions tls_material{};
    tls_material.certificate_chain = fiber::net::TlsPemSource::from_file(cert.path());
    tls_material.private_key = fiber::net::TlsPemSource::from_file(key.path());
    auto tls_credential = fiber::net::TlsCredential::create(tls_material);
    ASSERT_TRUE(tls_credential);
    fiber::http::Http3Endpoint::Options server_options;
    server_options.tls.configure_callback = &fiber::net::configure_tls_with_credential;
    server_options.tls.configure_ctx = &*tls_credential;

    fiber::http::HttpHandler handler = [](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
        static const std::vector<std::string> kTypes{"text/plain"};
        auto base = fiber::http::make_http_response_writer(exchange);
        fiber::lite_nginx::runtime::GzipResponseWriter gzip(
                exchange, base, {.enabled = true, .types = kTypes, .min_length = 1, .compression_level = 1});
        auto response = gzip.writer();
        fiber::http::HttpHeaders headers(exchange.pool());
        headers.set("Content-Type", "text/plain");
        headers.set("Content-Length", std::to_string(kBody.size()));
        auto header_result = co_await response.send_header({
                .kind = fiber::http::OutgoingHeaderKind::Final,
                .status_code = 200,
                .headers = &headers,
                .body = fiber::http::HttpBodySpec::ContentLength(kBody.size()),
                .end_stream = false,
        });
        if (header_result) {
            (void) co_await response.write_all(reinterpret_cast<const std::uint8_t *>(kBody.data()), kBody.size(), true,
                                               2s);
        }
    };
    fiber::http::Server server(group.at(0), std::move(handler));
    server_options.address = {fiber::net::IpAddress::loopback_v4(), 0};
    auto *server_endpoint = server.add_endpoint<fiber::http::Http3Endpoint>(std::move(server_options));
    ASSERT_TRUE(server.start());
    fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask { co_await server.serve(); });

    fiber::quic::QuicUdpEndpoint client_endpoint(group.at(0));
    fiber::quic::QuicUdpEndpoint::EndpointOptions endpoint_options;
    endpoint_options.bind_addr = {fiber::net::IpAddress::loopback_v4(), 0};
    ASSERT_TRUE(client_endpoint.init(endpoint_options));

    std::promise<Http3GzipOutcome> client_promise;
    auto client_future = client_promise.get_future();
    const fiber::net::SocketAddress server_addr = server_endpoint->local_addr();
    const std::string &cert_path = cert.path();
    fiber::async::spawn(group.at(0), [&]() {
        return run_http3_gzip_client(&client_endpoint, &server_addr, &cert_path, &client_promise);
    });

    const std::future_status client_status = client_future.wait_for(5s);
    Http3GzipOutcome outcome;
    if (client_status == std::future_status::ready) {
        outcome = client_future.get();
    }

    std::promise<void> close_promise;
    auto close_future = close_promise.get_future();
    fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
        co_await server.stop_and_wait();
        close_promise.set_value();
        co_return;
    });
    close_future.wait();
    group.stop();
    group.join();

    ASSERT_EQ(client_status, std::future_status::ready);
    EXPECT_EQ(outcome.error, fiber::common::IoErr::None);
    EXPECT_EQ(outcome.status_code, 200);
    EXPECT_EQ(outcome.content_encoding, "gzip");
    EXPECT_TRUE(outcome.content_length.empty());
    EXPECT_TRUE(outcome.body_complete);
    EXPECT_EQ(outcome.request_outcome, fiber::http::Http3RequestOutcome::Complete);
    EXPECT_EQ(gunzip_body(outcome.body), kBody);
}

TEST(LiteNginxRuntimeTest, CompressesUnknownLengthProxyResponse) {
    const std::string body = "unknown-length proxy body unknown-length proxy body unknown-length proxy body";
    SingleRequestUpstream upstream("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n" + body,
                                   nullptr);
    ASSERT_NE(upstream.port(), 0);

    const std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);
    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;
    gzip on;
    gzip_types text/plain;
    gzip_min_length 1;

    server {
        server_name localhost;
        location /* {
            proxy_pass http://127.0.0.1:UPSTREAM_PORT;
        }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("UPSTREAM_PORT"), sizeof("UPSTREAM_PORT") - 1,
                        std::to_string(upstream.port()));

    auto config = ConfigLoader::load_from_string(config_text, "gzip_unknown_length_proxy.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;
    auto runtime = RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;
    RuntimeHarness harness(*runtime);

    const int client = connect_client(harness.port());
    ASSERT_GE(client, 0);
    static constexpr std::string_view kRequest = "GET /proxy HTTP/1.1\r\n"
                                                 "Host: localhost\r\n"
                                                 "Accept-Encoding: gzip\r\n"
                                                 "Connection: close\r\n\r\n";
    ASSERT_TRUE(send_all(client, kRequest));
    const std::string response = recv_until_close(client);
    ::close(client);

    EXPECT_NE(response.find("Content-Encoding: gzip\r\n"), std::string::npos) << response;
    EXPECT_NE(response.find("Transfer-Encoding: chunked\r\n"), std::string::npos) << response;
    EXPECT_EQ(response.find("Content-Length:"), std::string::npos) << response;
    const std::string compressed = decode_chunked_body(response);
    ASSERT_FALSE(compressed.empty());
    EXPECT_EQ(gunzip_body(compressed), body);
}

TEST(LiteNginxRuntimeTest, ScriptFileLocationServesScriptResponse) {
    const std::string script_path = "/tmp/lite_nginx_script_location_test.js";
    {
        std::ofstream file(script_path, std::ios::binary | std::ios::trunc);
        ASSERT_TRUE(file.good());
        file << "resp.sendJson(200, {msg: \"hello-script\", path: req.getPath()});";
    }

    std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);

    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;

    server {
        server_name localhost;
        location /* {
            script_file SCRIPT_PATH;
        }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("SCRIPT_PATH"), sizeof("SCRIPT_PATH") - 1, script_path);

    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(config_text, "script_location.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;

    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;
    ASSERT_TRUE(runtime->script_library != nullptr);
    ASSERT_EQ(runtime->servers[0].locations.size(), 1U);
    ASSERT_TRUE(runtime->servers[0].locations[0].script != nullptr);

    RuntimeHarness harness(*runtime);

    int client = connect_client(harness.port());
    ASSERT_GE(client, 0);

    const char request[] = "GET /hello HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    ASSERT_EQ(::send(client, request, sizeof(request) - 1, 0), static_cast<ssize_t>(sizeof(request) - 1));

    std::string response = recv_http_response(client);
    ::close(client);

    EXPECT_NE(response.find("HTTP/1.1 200 OK\r\n"), std::string::npos) << response;
    EXPECT_NE(response.find("application/json"), std::string::npos) << response;
    EXPECT_NE(response.find("\"msg\":\"hello-script\""), std::string::npos) << response;
    EXPECT_NE(response.find("\"path\":\"/hello\""), std::string::npos) << response;

    ::unlink(script_path.c_str());
}

// One lite_nginx with a 1 KiB script heap limit. Plain listeners are driven over raw sockets so
// the tests can pin exactly what reaches the wire; TLS ones serve the HTTP/2 client.
class ScriptHeapLimitServer {
public:
    explicit ScriptHeapLimitServer(std::string_view script_source, bool tls = false) :
        script_("script_heap_limit", script_source) {
        const std::uint16_t port = reserve_loopback_port();
        std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT TLS_FLAG;
    connection_pool { keepalive_size 8; keepalive_timeout 30s; }
    upstream backend { server 127.0.0.1:1; }
    server {
        server_name localhost;
        TLS_FILES
        location /* {
            script_max_heap_size 1k;
            script_file SCRIPT_PATH;
        }
    }
}
)";
        std::string tls_files;
        if (tls) {
            tls_files = "certificate " + cert_.path() + "; certificate_key " + key_.path() + ";";
        }
        config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
        config_text.replace(config_text.find("TLS_FLAG"), sizeof("TLS_FLAG") - 1, tls ? "ssl" : "");
        config_text.replace(config_text.find("TLS_FILES"), sizeof("TLS_FILES") - 1, tls_files);
        config_text.replace(config_text.find("SCRIPT_PATH"), sizeof("SCRIPT_PATH") - 1, script_.path());
        auto config = ConfigLoader::load_from_string(config_text, "script_heap_limit.conf");
        EXPECT_TRUE(config.has_value()) << (config ? "" : config.error().message);
        if (config) {
            auto runtime = RuntimeBuilder::build(*config);
            EXPECT_TRUE(runtime.has_value()) << (runtime ? "" : runtime.error().message);
            if (runtime) {
                harness_ = std::make_unique<RuntimeHarness>(*runtime);
            }
        }
    }

    [[nodiscard]] std::uint16_t port() const { return harness_->port(); }

private:
    TestPemFile cert_{"script-heap-cert", kSelfSignedCertPem};
    TestPemFile key_{"script-heap-key", kSelfSignedKeyPem};
    TestScriptFile script_;
    std::unique_ptr<RuntimeHarness> harness_;
};

struct Http2PostOutcome {
    fiber::common::IoErr error = fiber::common::IoErr::None;
    int status_code = 0;
    std::string body;
};

// Posts body over HTTP/2, announcing declared_length as its Content-Length when set, whether
// or not that is the truth.
fiber::async::DetachedTask run_http2_post(fiber::event::EventLoop *loop, std::uint16_t port,
                                          std::optional<std::size_t> declared_length, const std::string *body,
                                          std::promise<Http2PostOutcome> *promise) {
    Http2PostOutcome outcome;
    fiber::http::HttpClientTlsOptions tls;
    tls.server_name = "localhost";

    auto connection = std::make_shared<fiber::http::Http2ClientConnection>(*loop);
    auto connect_result = co_await connection->connect(
            fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), port), 5s, tls);
    if (!connect_result) {
        outcome.error = connect_result.error();
        promise->set_value(std::move(outcome));
        co_return;
    }
    auto run_state = std::make_shared<Http2RunState>();
    fiber::async::spawn(*loop, [connection, run_state]() { return run_http2_connection(connection, run_state); });

    fiber::mem::BufPool pool;
    fiber::http::HttpHeaders headers(pool);
    if (declared_length) {
        headers.set("content-length", std::to_string(*declared_length));
    }
    fiber::http::ClientHttp2Exchange exchange(*connection, pool);
    auto send_result = co_await exchange.send_request_header(
            {
                    .method = fiber::http::HttpMethod::Post,
                    .scheme = "https",
                    .authority = "localhost",
                    .path = "/x",
                    .headers = &headers,
            },
            false, 2s);
    if (!send_result) {
        outcome.error = send_result.error();
    } else {
        auto write_result = co_await exchange.write_all(reinterpret_cast<const std::uint8_t *>(body->data()),
                                                        body->size(), true, 2s);
        if (!write_result) {
            outcome.error = write_result.error();
        }
    }
    if (outcome.error == fiber::common::IoErr::None) {
        auto header_result = co_await exchange.read_header(2s);
        if (!header_result) {
            outcome.error = header_result.error();
        } else {
            outcome.status_code = (*header_result)->status_code;
            for (bool complete = false; !complete;) {
                auto body_result = co_await exchange.read_body(std::size_t{64} * 1024, 2s);
                if (!body_result) {
                    outcome.error = body_result.error();
                    break;
                }
                complete = body_result->complete();
                outcome.body.append(chain_to_string(std::move(*body_result)));
            }
        }
    }

    connection->shutdown();
    for (int i = 0; i < 500 && !run_state->done.load(std::memory_order_acquire); ++i) {
        co_await fiber::async::sleep(1ms);
    }
    promise->set_value(std::move(outcome));
}

Http2PostOutcome http2_post(std::uint16_t port, std::optional<std::size_t> declared_length, const std::string &body) {
    fiber::event::EventLoopGroup client_group(1);
    client_group.start();
    std::promise<Http2PostOutcome> promise;
    auto future = promise.get_future();
    fiber::async::spawn(client_group.at(0),
                        [&]() { return run_http2_post(&client_group.at(0), port, declared_length, &body, &promise); });
    Http2PostOutcome outcome;
    const std::future_status status = future.wait_for(5s);
    if (status == std::future_status::ready) {
        outcome = future.get();
    } else {
        outcome.error = fiber::common::IoErr::TimedOut;
    }
    client_group.stop();
    client_group.join();
    return outcome;
}

std::string post_with_length(std::string_view body) {
    std::string request = "POST /x HTTP/1.1\r\nHost: localhost\r\nContent-Length: ";
    request.append(std::to_string(body.size()));
    request.append("\r\n\r\n");
    request.append(body);
    return request;
}

std::string chunked_post(std::size_t chunks, std::size_t chunk_bytes, char fill) {
    std::string request = "POST /x HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n";
    char size[32];
    char *const end = std::to_chars(size, size + sizeof(size), chunk_bytes, 16).ptr;
    for (std::size_t i = 0; i < chunks; ++i) {
        request.append(size, end);
        request.append("\r\n");
        request.append(chunk_bytes, fill);
        request.append("\r\n");
    }
    request.append("0\r\n\r\n");
    return request;
}

constexpr std::string_view kEchoBody = "resp.send(200, req.readBinary());";

TEST(LiteNginxRuntimeTest, ScriptHeapLimitRefusesKnownLengthBodyAndKeepsTheConnection) {
    ScriptHeapLimitServer server(kEchoBody);
    const int client = connect_client(server.port());
    ASSERT_GE(client, 0);

    ASSERT_TRUE(send_all(client, post_with_length(std::string(4096, 'a'))));
    const std::string refused = recv_http_response(client);
    EXPECT_NE(refused.find("HTTP/1.1 500"), std::string::npos) << refused;
    EXPECT_NE(refused.find("OutOfMemory"), std::string::npos) << refused;

    // The discarded body left the stream at the next request's boundary.
    ASSERT_TRUE(send_all(client, post_with_length("abc")));
    const std::string next = recv_http_response(client);
    ::close(client);
    EXPECT_NE(next.find("HTTP/1.1 200"), std::string::npos) << next;
    EXPECT_TRUE(next.ends_with("\r\n\r\nabc")) << next;
}

// The script only continues once the refused body is gone, so nothing may answer early.
TEST(LiteNginxRuntimeTest, ScriptHeapLimitReadsARefusedBodyToTheEnd) {
    ScriptHeapLimitServer server(kEchoBody);
    const int client = connect_client(server.port());
    ASSERT_GE(client, 0);

    const std::string request = post_with_length(std::string(4096, 'a'));
    const std::string_view all(request);
    const std::size_t held_back = 1024;
    ASSERT_TRUE(send_all(client, all.substr(0, all.size() - held_back)));
    pollfd readable{.fd = client, .events = POLLIN, .revents = 0};
    EXPECT_EQ(::poll(&readable, 1, 200), 0);

    ASSERT_TRUE(send_all(client, all.substr(all.size() - held_back)));
    const std::string refused = recv_http_response(client);
    ::close(client);
    EXPECT_NE(refused.find("OutOfMemory"), std::string::npos) << refused;
}

// Part of this body was already read when it stopped fitting, so the rest must go too.
TEST(LiteNginxRuntimeTest, ScriptHeapLimitDiscardsThePartOfAChunkedBodyNotYetRead) {
    ScriptHeapLimitServer server(kEchoBody);
    const int client = connect_client(server.port());
    ASSERT_GE(client, 0);

    const std::string request = chunked_post(8, 512, 'a');
    const std::string_view all(request);
    // Cut inside the last chunk: at a chunk boundary the read itself would wait for more, and
    // this test would pass without any discard.
    const std::size_t held_back = 100 + sizeof("\r\n0\r\n\r\n") - 1;
    ASSERT_TRUE(send_all(client, all.substr(0, all.size() - held_back)));
    pollfd readable{.fd = client, .events = POLLIN, .revents = 0};
    EXPECT_EQ(::poll(&readable, 1, 200), 0);

    ASSERT_TRUE(send_all(client, all.substr(all.size() - held_back)));
    const std::string refused = recv_http_response(client);
    ::close(client);
    EXPECT_NE(refused.find("OutOfMemory"), std::string::npos) << refused;
}

TEST(LiteNginxRuntimeTest, ScriptHeapLimitRefusesChunkedBodyPartWayThrough) {
    ScriptHeapLimitServer server(kEchoBody);
    const int client = connect_client(server.port());
    ASSERT_GE(client, 0);

    ASSERT_TRUE(send_all(client, chunked_post(8, 512, 'a')));
    const std::string refused = recv_http_response(client);
    EXPECT_NE(refused.find("HTTP/1.1 500"), std::string::npos) << refused;
    EXPECT_NE(refused.find("OutOfMemory"), std::string::npos) << refused;

    ASSERT_TRUE(send_all(client, post_with_length("abc")));
    const std::string next = recv_http_response(client);
    ::close(client);
    EXPECT_NE(next.find("HTTP/1.1 200"), std::string::npos) << next;
}

TEST(LiteNginxRuntimeTest, ScriptHeapLimitAcceptsChunkedBodyThatFits) {
    ScriptHeapLimitServer server(kEchoBody);
    const int client = connect_client(server.port());
    ASSERT_GE(client, 0);

    ASSERT_TRUE(send_all(client, chunked_post(100, 5, 'c')));
    const std::string response = recv_http_response(client);
    ::close(client);
    EXPECT_NE(response.find("HTTP/1.1 200"), std::string::npos) << response;
    EXPECT_TRUE(response.ends_with("\r\n\r\n" + std::string(500, 'c'))) << response;
}

TEST(LiteNginxRuntimeTest, ScriptHeapLimitDoesNotInviteARefusedUpload) {
    ScriptHeapLimitServer server(kEchoBody);
    const int client = connect_client(server.port());
    ASSERT_GE(client, 0);

    ASSERT_TRUE(send_all(client, "POST /x HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4096\r\n"
                                 "Expect: 100-continue\r\n\r\n"));
    const std::string response = recv_http_response(client);
    ::close(client);
    EXPECT_EQ(response.find("100 Continue"), std::string::npos) << response;
    EXPECT_NE(response.find("HTTP/1.1 500"), std::string::npos) << response;
}

TEST(LiteNginxRuntimeTest, ScriptHeapLimitStillContinuesABodyThatFits) {
    ScriptHeapLimitServer server(kEchoBody);
    const int client = connect_client(server.port());
    ASSERT_GE(client, 0);

    ASSERT_TRUE(send_all(client, "POST /x HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\n"
                                 "Expect: 100-continue\r\n\r\n"));
    std::array<char, 256> interim{};
    const ssize_t got = ::recv(client, interim.data(), interim.size(), 0);
    ASSERT_GT(got, 0);
    EXPECT_NE(std::string_view(interim.data(), static_cast<std::size_t>(got)).find("100 Continue"), std::string::npos);

    ASSERT_TRUE(send_all(client, "abc"));
    const std::string response = recv_http_response(client);
    ::close(client);
    EXPECT_NE(response.find("HTTP/1.1 200"), std::string::npos) << response;
    EXPECT_TRUE(response.ends_with("\r\n\r\nabc")) << response;
}

TEST(LiteNginxRuntimeTest, ScriptReadsABodyOverHttp2WithAndWithoutALength) {
    ScriptHeapLimitServer server(kEchoBody, /*tls=*/true);
    const std::string body(500, 'h');

    const Http2PostOutcome declared = http2_post(server.port(), body.size(), body);
    EXPECT_EQ(declared.error, fiber::common::IoErr::None);
    EXPECT_EQ(declared.status_code, 200);
    EXPECT_EQ(declared.body, body);

    const Http2PostOutcome undeclared = http2_post(server.port(), std::nullopt, body);
    EXPECT_EQ(undeclared.error, fiber::common::IoErr::None);
    EXPECT_EQ(undeclared.status_code, 200);
    EXPECT_EQ(undeclared.body, body);
}

TEST(LiteNginxRuntimeTest, ScriptHeapLimitRefusesHttp2BodiesWithAndWithoutALength) {
    ScriptHeapLimitServer server(kEchoBody, /*tls=*/true);
    const std::string body(4096, 'h');

    const Http2PostOutcome declared = http2_post(server.port(), body.size(), body);
    EXPECT_EQ(declared.status_code, 500);
    EXPECT_NE(declared.body.find("OutOfMemory"), std::string::npos) << declared.body;

    const Http2PostOutcome undeclared = http2_post(server.port(), std::nullopt, body);
    EXPECT_EQ(undeclared.status_code, 500);
    EXPECT_NE(undeclared.body.find("OutOfMemory"), std::string::npos) << undeclared.body;
}

// HTTP/2 does not bind DATA to Content-Length yet, so a dishonest length reaches readBinary.
// However that gets rejected, the body must not come back as a success.
TEST(LiteNginxRuntimeTest, Http2BodyDisagreeingWithContentLengthIsNeverEchoed) {
    ScriptHeapLimitServer server(kEchoBody, /*tls=*/true);
    const std::string body(800, 'h');

    const Http2PostOutcome overrun = http2_post(server.port(), 3, body);
    EXPECT_NE(overrun.status_code, 200) << overrun.body;

    const Http2PostOutcome short_of_it = http2_post(server.port(), 900, body);
    EXPECT_NE(short_of_it.status_code, 200) << short_of_it.body;
}

TEST(LiteNginxRuntimeTest, ScriptHeapLimitBoundsWhatJsonExpandsInto) {
    ScriptHeapLimitServer server("req.readJson(); resp.send(200, \"parsed\");");
    const int client = connect_client(server.port());
    ASSERT_GE(client, 0);

    std::string body = "[";
    for (int i = 0; i < 300; ++i) {
        body += "[],";
    }
    body.back() = ']';
    ASSERT_LT(body.size(), 1024U); // the text alone would fit the limit
    ASSERT_TRUE(send_all(client, post_with_length(body)));
    const std::string refused = recv_http_response(client);
    EXPECT_NE(refused.find("HTTP/1.1 500"), std::string::npos) << refused;
    EXPECT_NE(refused.find("OutOfMemory"), std::string::npos) << refused;

    ASSERT_TRUE(send_all(client, post_with_length("[1,2]")));
    const std::string next = recv_http_response(client);
    ::close(client);
    EXPECT_NE(next.find("HTTP/1.1 200"), std::string::npos) << next;
}

// The first bytes already rule the body out, but the script resumes with it consumed.
TEST(LiteNginxRuntimeTest, ReadJsonReadsAnInvalidBodyToTheEnd) {
    ScriptHeapLimitServer server("req.readJson();");
    const int client = connect_client(server.port());
    ASSERT_GE(client, 0);

    const std::string request = post_with_length("{bad" + std::string(4096, 'x'));
    const std::string_view all(request);
    const std::size_t held_back = 1024;
    ASSERT_TRUE(send_all(client, all.substr(0, all.size() - held_back)));
    pollfd readable{.fd = client, .events = POLLIN, .revents = 0};
    EXPECT_EQ(::poll(&readable, 1, 200), 0);

    ASSERT_TRUE(send_all(client, all.substr(all.size() - held_back)));
    const std::string response = recv_http_response(client);
    ::close(client);
    EXPECT_NE(response.find("invalid json body"), std::string::npos) << response;
}

TEST(LiteNginxRuntimeTest, ScriptCanAnswerAHeapLimitRefusalItself) {
    ScriptHeapLimitServer server("try { req.readBinary(); } catch (e) { resp.send(413, \"too big\"); }");
    const int client = connect_client(server.port());
    ASSERT_GE(client, 0);

    ASSERT_TRUE(send_all(client, post_with_length(std::string(4096, 'a'))));
    const std::string response = recv_http_response(client);
    ::close(client);
    EXPECT_NE(response.find("HTTP/1.1 413"), std::string::npos) << response;
    EXPECT_TRUE(response.ends_with("too big")) << response;
}

TEST(LiteNginxRuntimeTest, ProxyPassRefusesABodyAlreadyConsumed) {
    ScriptHeapLimitServer server("directive svc = http \"@backend\";"
                                 "req.readBinary();"
                                 "try { svc.proxyPass(); resp.send(200, \"forwarded\"); }"
                                 "catch (e) { resp.sendJson(200, {caught: e}); }");
    const int client = connect_client(server.port());
    ASSERT_GE(client, 0);

    ASSERT_TRUE(send_all(client, post_with_length("abc")));
    const std::string response = recv_http_response(client);
    ::close(client);
    EXPECT_NE(response.find("already consumed"), std::string::npos) << response;
}

// A proxyPass that never reached the upstream has not touched the body.
TEST(LiteNginxRuntimeTest, FailedProxyConnectLeavesTheBodyReadable) {
    ScriptHeapLimitServer server("directive svc = http \"@backend\";"
                                 "try { svc.proxyPass(); } catch (e) { }"
                                 "resp.send(200, req.readBinary());");
    const int client = connect_client(server.port());
    ASSERT_GE(client, 0);

    ASSERT_TRUE(send_all(client, post_with_length("abc")));
    const std::string response = recv_http_response(client);
    ::close(client);
    EXPECT_NE(response.find("HTTP/1.1 200"), std::string::npos) << response;
    EXPECT_TRUE(response.ends_with("\r\n\r\nabc")) << response;
}

TEST(LiteNginxRuntimeTest, ScriptBodyConsumersMapIncrementalLimitFailureTo413) {
    TestScriptFile script("body_limit", "req.discardBody(); return req.readBinary();");
    ASSERT_TRUE(script.ok());

    const std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);
    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;
    server {
        server_name localhost;
        location /* {
            client_max_body_size 5;
            script_file SCRIPT_PATH;
        }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("SCRIPT_PATH"), sizeof("SCRIPT_PATH") - 1, script.path());

    auto config = ConfigLoader::load_from_string(config_text, "script_body_limit.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;
    auto runtime = RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;

    RuntimeHarness harness(*runtime);
    const int client = connect_client(harness.port());
    ASSERT_GE(client, 0);
    const char request[] = "POST /upload HTTP/1.1\r\n"
                           "Host: localhost\r\n"
                           "Transfer-Encoding: chunked\r\n"
                           "Connection: close\r\n"
                           "\r\n"
                           "6\r\nabcdef\r\n"
                           "0\r\n\r\n";
    ASSERT_EQ(::send(client, request, sizeof(request) - 1, 0), static_cast<ssize_t>(sizeof(request) - 1));

    const std::string response = recv_http_response(client);
    ::close(client);

    EXPECT_NE(response.find("HTTP/1.1 413 Payload Too Large\r\n"), std::string::npos) << response;
    EXPECT_EQ(response.find("HTTP/1.1 500"), std::string::npos) << response;
}

// Drives a single GET /x through a script_file location whose script is `script_body`, and
// returns the raw HTTP/1.1 response. Used to check how run_script synthesizes a response from
// the script outcome (Value -> 200+json, Void -> 204, Exception -> 500+json, Abort -> 500+json)
// when the script never called resp.* / http.proxyPass itself.
std::string run_script_result_response(std::string_view script_body) {
    const std::string script_path = "/tmp/lite_nginx_script_result_test.js";
    {
        std::ofstream file(script_path, std::ios::binary | std::ios::trunc);
        if (!file.good()) {
            return {};
        }
        file << script_body;
    }

    std::uint16_t port = reserve_loopback_port();
    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;
    server {
        server_name localhost;
        location /* {
            script_file SCRIPT_PATH;
        }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("SCRIPT_PATH"), sizeof("SCRIPT_PATH") - 1, script_path);

    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(config_text, "script_result.conf");
    if (!config.has_value()) {
        ::unlink(script_path.c_str());
        return {};
    }
    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    if (!runtime.has_value()) {
        ::unlink(script_path.c_str());
        return {};
    }
    RuntimeHarness harness(*runtime);

    int client = connect_client(harness.port());
    const char request[] = "GET /x HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    (void) ::send(client, request, sizeof(request) - 1, 0);
    std::string response = recv_http_response(client);
    ::close(client);
    ::unlink(script_path.c_str());
    return response;
}

// resp.sendJson sends a body in pieces once it passes 64 KiB. kRows of these make a body well past that.
constexpr std::size_t kLargeJsonRows = 300;

std::string json_row_source() { return "let row = {id: 7, name: strings.repeat(\"n\", 1000), ok: true};\n"; }

std::string json_rows_source(std::size_t rows) {
    std::string out = "[";
    for (std::size_t i = 0; i < rows; ++i) {
        out.append(i == 0 ? "row" : ",row");
    }
    out.push_back(']');
    return out;
}

std::string expected_json_rows(std::size_t rows) {
    const std::string row = R"({"id":7,"name":")" + std::string(1000, 'n') + R"(","ok":true})";
    std::string out = R"({"rows":[)";
    for (std::size_t i = 0; i < rows; ++i) {
        if (i != 0) {
            out.push_back(',');
        }
        out.append(row);
    }
    out.append(R"(],"tail":"end"})");
    return out;
}

std::string send_json_rows_source(std::size_t rows) {
    return json_row_source() + "resp.sendJson(200, {rows: " + json_rows_source(rows) + ", tail: \"end\"});";
}

// A body that passes the flush size before the encoder reaches a value it cannot write.
std::string send_json_failing_late_source() {
    return json_row_source() + "resp.sendJson(200, {rows: " + json_rows_source(kLargeJsonRows) +
           ", bad: \"\xF0\x9F\x98\x80\"[0]});";
}

std::string body_after_headers(std::string_view response) {
    const std::size_t header_end = response.find("\r\n\r\n");
    return header_end == std::string_view::npos ? std::string() : std::string(response.substr(header_end + 4));
}

// Serves source at every path, sends request on one connection and reads until the server closes it.
std::string script_response_until_close(std::string_view source, std::string_view request,
                                        std::string_view http_directives = {},
                                        std::string_view locations = "location /* { script_file SCRIPT_PATH; }") {
    TestScriptFile script("large_json", source);
    if (!script.ok()) {
        ADD_FAILURE() << "cannot write the script";
        return {};
    }
    const std::uint16_t port = reserve_loopback_port();
    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;
    HTTP_DIRECTIVES
    server {
        server_name localhost;
        LOCATIONS
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("HTTP_DIRECTIVES"), sizeof("HTTP_DIRECTIVES") - 1, http_directives);
    config_text.replace(config_text.find("LOCATIONS"), sizeof("LOCATIONS") - 1, locations);
    if (const std::size_t pos = config_text.find("SCRIPT_PATH"); pos != std::string::npos) {
        config_text.replace(pos, sizeof("SCRIPT_PATH") - 1, script.path());
    }

    auto config = ConfigLoader::load_from_string(config_text, "large_json.conf");
    if (!config.has_value()) {
        ADD_FAILURE() << config.error().message;
        return {};
    }
    auto runtime = RuntimeBuilder::build(*config);
    if (!runtime.has_value()) {
        ADD_FAILURE() << runtime.error().message;
        return {};
    }
    RuntimeHarness harness(*runtime);
    const int client = connect_client(harness.port());
    if (client < 0 || !send_all(client, request)) {
        ADD_FAILURE() << "cannot send the request";
        return {};
    }
    std::string response = recv_until_close(client);
    ::close(client);
    return response;
}

constexpr std::string_view kCloseRequest = "GET /x HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";

TEST(LiteNginxRuntimeTest, LargeSendJsonGoesOutInChunks) {
    const std::string response = script_response_until_close(send_json_rows_source(kLargeJsonRows), kCloseRequest);
    const std::string expected = expected_json_rows(kLargeJsonRows);

    EXPECT_NE(response.find("HTTP/1.1 200 OK\r\n"), std::string::npos) << response.substr(0, 300);
    EXPECT_NE(response.find("Content-Type: application/json\r\n"), std::string::npos) << response.substr(0, 300);
    EXPECT_NE(response.find("Transfer-Encoding: chunked\r\n"), std::string::npos) << response.substr(0, 300);
    EXPECT_EQ(response.find("Content-Length:"), std::string::npos) << response.substr(0, 300);
    EXPECT_EQ(decode_chunked_body(response), expected);

    // The first chunk is one flush, not the whole body.
    const std::string body = body_after_headers(response);
    std::size_t first_chunk = 0;
    const auto parsed = std::from_chars(body.data(), body.data() + body.size(), first_chunk, 16);
    ASSERT_EQ(parsed.ec, std::errc());
    EXPECT_GE(first_chunk, std::size_t{64} * 1024);
    EXPECT_LT(first_chunk, std::size_t{70} * 1024);
}

TEST(LiteNginxRuntimeTest, SmallSendJsonKeepsContentLength) {
    const std::string response = script_response_until_close(send_json_rows_source(10), kCloseRequest);
    const std::string expected = expected_json_rows(10);

    EXPECT_NE(response.find("Content-Length: " + std::to_string(expected.size()) + "\r\n"), std::string::npos)
            << response.substr(0, 300);
    EXPECT_EQ(response.find("Transfer-Encoding:"), std::string::npos) << response.substr(0, 300);
    EXPECT_EQ(body_after_headers(response), expected);
}

TEST(LiteNginxRuntimeTest, LargeScriptReturnValueGoesOutInChunks) {
    const std::string source =
            json_row_source() + "return {rows: " + json_rows_source(kLargeJsonRows) + ", tail: \"end\"};";
    const std::string response = script_response_until_close(source, kCloseRequest);
    EXPECT_NE(response.find("Transfer-Encoding: chunked\r\n"), std::string::npos) << response.substr(0, 300);
    EXPECT_EQ(decode_chunked_body(response), expected_json_rows(kLargeJsonRows));
}

TEST(LiteNginxRuntimeTest, LargeSendJsonOfOneStringGoesOutInChunks) {
    const std::string response =
            script_response_until_close(R"(resp.sendJson(200, strings.repeat("\n", 1000000));)", kCloseRequest);
    std::string expected = "\"";
    for (int i = 0; i < 1000000; ++i) {
        expected.append("\\n");
    }
    expected.push_back('"');
    EXPECT_NE(response.find("Transfer-Encoding: chunked\r\n"), std::string::npos) << response.substr(0, 300);
    EXPECT_EQ(decode_chunked_body(response), expected);
}

TEST(LiteNginxRuntimeTest, LargeSendJsonToHttp10EndsWithTheConnection) {
    const std::string response = script_response_until_close(send_json_rows_source(kLargeJsonRows),
                                                             "GET /x HTTP/1.0\r\nHost: localhost\r\n\r\n");
    EXPECT_EQ(response.find("Transfer-Encoding:"), std::string::npos) << response.substr(0, 300);
    EXPECT_EQ(response.find("Content-Length:"), std::string::npos) << response.substr(0, 300);
    EXPECT_EQ(body_after_headers(response), expected_json_rows(kLargeJsonRows));
}

TEST(LiteNginxRuntimeTest, LargeSendJsonIsCompressed) {
    const std::string response = script_response_until_close(send_json_rows_source(kLargeJsonRows),
                                                             "GET /x HTTP/1.1\r\n"
                                                             "Host: localhost\r\n"
                                                             "Accept-Encoding: gzip\r\n"
                                                             "Connection: close\r\n\r\n",
                                                             "gzip on;\n    gzip_types application/json;");
    EXPECT_NE(response.find("Content-Encoding: gzip\r\n"), std::string::npos) << response.substr(0, 300);
    EXPECT_EQ(gunzip_body(decode_chunked_body(response)), expected_json_rows(kLargeJsonRows));
}

TEST(LiteNginxRuntimeTest, ConnectionServesAnotherRequestAfterLargeSendJson) {
    TestScriptFile script("large_json_keepalive", send_json_rows_source(kLargeJsonRows));
    ASSERT_TRUE(script.ok());
    const std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);
    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;
    server {
        server_name localhost;
        location /* {
            script_file SCRIPT_PATH;
        }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("SCRIPT_PATH"), sizeof("SCRIPT_PATH") - 1, script.path());
    auto config = ConfigLoader::load_from_string(config_text, "large_json_keepalive.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;
    auto runtime = RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;
    RuntimeHarness harness(*runtime);

    const int client = connect_client(harness.port());
    ASSERT_GE(client, 0);
    const std::string expected = expected_json_rows(kLargeJsonRows);
    for (int i = 0; i < 2; ++i) {
        ASSERT_TRUE(send_all(client, "GET /x HTTP/1.1\r\nHost: localhost\r\n\r\n"));
        const std::string response = recv_until_contains(client, "\r\n0\r\n\r\n");
        EXPECT_EQ(decode_chunked_body(response), expected) << i;
    }
    ::close(client);
}

TEST(LiteNginxRuntimeTest, SendJsonEncodesNonFiniteNumbersAsStrings) {
    const std::string response = script_response_until_close(
            "let inf = 1e308 * 10; resp.sendJson(200, {nan: inf - inf, inf: inf, neg: 0 - inf});", kCloseRequest);
    EXPECT_NE(response.find("HTTP/1.1 200 OK\r\n"), std::string::npos) << response;
    EXPECT_EQ(body_after_headers(response), "{\"nan\":\"NaN\",\"inf\":\"Infinity\",\"neg\":\"-Infinity\"}");
}

TEST(LiteNginxRuntimeTest, SendJsonFailureBeforeTheFlushIsStillCatchable) {
    const std::string response =
            script_response_until_close("try { resp.sendJson(200, {bad: \"\xF0\x9F\x98\x80\"[0]}); } "
                                        "catch (e) { resp.sendJson(503, {handled: true}); }",
                                        kCloseRequest);
    EXPECT_NE(response.find("HTTP/1.1 503 "), std::string::npos) << response;
    EXPECT_EQ(body_after_headers(response), "{\"handled\":true}");
}

TEST(LiteNginxRuntimeTest, SendJsonFailureAfterTheFlushCutsTheResponse) {
    // The catch cannot change a response that is on its way, and must not disturb it either.
    const std::string uncaught = script_response_until_close(send_json_failing_late_source(), kCloseRequest);
    const std::string caught = script_response_until_close(
            "try {\n" + send_json_failing_late_source() + "\n} catch (e) { resp.sendJson(503, {handled: true}); }",
            kCloseRequest);

    for (const std::string *response: {&uncaught, &caught}) {
        EXPECT_NE(response->find("HTTP/1.1 200 OK\r\n"), std::string::npos) << response->substr(0, 300);
        EXPECT_NE(response->find("Transfer-Encoding: chunked\r\n"), std::string::npos) << response->substr(0, 300);
        EXPECT_GT(response->size(), std::size_t{64} * 1024);
        EXPECT_EQ(response->find("\r\n0\r\n\r\n"), std::string::npos);
        EXPECT_TRUE(decode_chunked_body(*response).empty());
        EXPECT_EQ(response->find("handled"), std::string::npos);
    }
}

TEST(LiteNginxRuntimeTest, SendJsonFailureAfterTheFlushDoesNotWaitForTheScript) {
    // The script goes on after the failure, waiting for a body that never arrives. The client must
    // not wait with it: nothing else ends the response until the script does.
    TestScriptFile script("large_json_abort",
                          "try {\n" + send_json_failing_late_source() + "\n} catch (e) { req.discardBody(); }");
    ASSERT_TRUE(script.ok());
    const std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);
    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;
    server {
        server_name localhost;
        location /* {
            script_file SCRIPT_PATH;
        }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("SCRIPT_PATH"), sizeof("SCRIPT_PATH") - 1, script.path());
    auto config = ConfigLoader::load_from_string(config_text, "large_json_abort.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;
    auto runtime = RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;
    RuntimeHarness harness(*runtime);

    const int client = connect_client(harness.port());
    ASSERT_GE(client, 0);
    const timeval timeout{.tv_sec = 5, .tv_usec = 0};
    ASSERT_EQ(::setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)), 0);
    ASSERT_TRUE(send_all(client, "POST /x HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\n\r\nabc"));
    errno = 0;
    const std::string response = recv_until_close(client);
    const bool timed_out = errno == EAGAIN || errno == EWOULDBLOCK;
    ::close(client);
    EXPECT_FALSE(timed_out);
    EXPECT_GT(response.size(), std::size_t{64} * 1024);
}

TEST(LiteNginxRuntimeTest, CaughtBuiltInErrorCanBeSentAsJson) {
    const std::string response = script_response_until_close(
            "try { let x = 1 / 0; } catch (e) { resp.sendJson(200, {caught: e}); }", kCloseRequest);
    EXPECT_NE(response.find("HTTP/1.1 200 OK\r\n"), std::string::npos) << response;
    EXPECT_EQ(body_after_headers(response),
              R"({"caught":{"position":-1,"name":"RangeError","message":null,"meta":null}})");
}

TEST(LiteNginxRuntimeTest, ReturnValueThatCannotBeEncodedServes500) {
    const std::string response = script_response_until_close("return {bad: \"\xF0\x9F\x98\x80\"[0]};", kCloseRequest);
    EXPECT_NE(response.find("HTTP/1.1 500 "), std::string::npos) << response;
    EXPECT_NE(response.find("Content-Type: application/json\r\n"), std::string::npos) << response;
    EXPECT_EQ(body_after_headers(response), R"({"error":"TypeError"})");
}

constexpr std::string_view kHeadCloseRequest = "HEAD /x HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";

TEST(LiteNginxRuntimeTest, HeadRequestToScriptGetsHeadersWithNoBody) {
    const std::pair<std::string, std::string_view> cases[] = {
            {"resp.sendJson(200, {a: 1});", "Content-Type: application/json\r\n"},
            {send_json_rows_source(kLargeJsonRows), "Content-Type: application/json\r\n"},
            {"return {a: 1};", "Content-Type: application/json\r\n"},
            {"resp.send(200, \"text\");", "Content-Type: text/plain;charset=utf-8\r\n"},
    };
    for (const auto &[source, content_type]: cases) {
        const std::string response = script_response_until_close(source, kHeadCloseRequest);
        EXPECT_NE(response.find("HTTP/1.1 200 OK\r\n"), std::string::npos) << response.substr(0, 300);
        EXPECT_NE(response.find(content_type), std::string::npos) << response.substr(0, 300);
        EXPECT_EQ(response.find("Transfer-Encoding:"), std::string::npos) << response.substr(0, 300);
        EXPECT_TRUE(body_after_headers(response).empty()) << response.substr(0, 300);
    }
}

TEST(LiteNginxRuntimeTest, HeadRequestGetsTheHeadersOfGet) {
    const std::string source = send_json_rows_source(10);
    const std::string get = script_response_until_close(source, kCloseRequest);
    const std::string head = script_response_until_close(source, kHeadCloseRequest);
    EXPECT_NE(http_header_value(get, "Content-Length"), "");
    EXPECT_EQ(http_header_value(head, "Content-Length"), http_header_value(get, "Content-Length"));
    EXPECT_EQ(http_header_value(head, "Content-Type"), http_header_value(get, "Content-Type"));
    EXPECT_TRUE(body_after_headers(head).empty()) << head.substr(0, 300);
}

TEST(LiteNginxRuntimeTest, HeadRequestFailsLikeGetWhileTheBodyIsShort) {
    const std::string source = "resp.sendJson(200, {bad: \"\xF0\x9F\x98\x80\"[0]});";
    const std::string get = script_response_until_close(source, kCloseRequest);
    const std::string head = script_response_until_close(source, kHeadCloseRequest);
    EXPECT_NE(get.find("HTTP/1.1 500 "), std::string::npos) << get;
    EXPECT_NE(head.find("HTTP/1.1 500 "), std::string::npos) << head;
    EXPECT_TRUE(body_after_headers(head).empty()) << head;
}

TEST(LiteNginxRuntimeTest, HeadRequestStopsEncodingALongBody) {
    // GET would be aborted by the value at the end. HEAD never reaches it, so the connection stays up.
    const std::string response =
            script_response_until_close(send_json_failing_late_source(),
                                        "HEAD /x HTTP/1.1\r\nHost: localhost\r\n\r\n" + std::string(kHeadCloseRequest));
    const std::size_t first = response.find("HTTP/1.1 200 OK\r\n");
    ASSERT_NE(first, std::string::npos) << response;
    EXPECT_NE(response.find("HTTP/1.1 200 OK\r\n", first + 1), std::string::npos) << response;
    EXPECT_EQ(response.find("Content-Length:"), std::string::npos) << response;
    EXPECT_EQ(response.find("Transfer-Encoding:"), std::string::npos) << response;
    EXPECT_TRUE(response.ends_with("\r\n\r\n")) << response;
}

TEST(LiteNginxRuntimeTest, HeadRequestToErrorPageGetsHeadersWithNoBody) {
    const std::string closed_upstream =
            "location /* { proxy_pass http://127.0.0.1:" + std::to_string(reserve_loopback_port()) + "; }";
    const std::pair<std::string_view, std::string_view> cases[] = {
            {"location /known { script_file SCRIPT_PATH; }", "HTTP/1.1 404 "},
            {closed_upstream, "HTTP/1.1 502 "},
    };
    for (const auto &[locations, status_line]: cases) {
        const std::string get = script_response_until_close("return 1;", kCloseRequest, {}, locations);
        const std::string head = script_response_until_close("return 1;", kHeadCloseRequest, {}, locations);
        EXPECT_NE(get.find(status_line), std::string::npos) << get;
        EXPECT_NE(head.find(status_line), std::string::npos) << head;
        EXPECT_FALSE(body_after_headers(get).empty()) << get;
        EXPECT_TRUE(body_after_headers(head).empty()) << head;
        EXPECT_EQ(http_header_value(head, "Content-Length"), http_header_value(get, "Content-Length"));
    }
}

TEST(LiteNginxRuntimeTest, HeadRequestToFailingScriptKeepsTheStatus) {
    const std::string response = script_response_until_close("let x = 1 / 0;", kHeadCloseRequest);
    EXPECT_NE(response.find("HTTP/1.1 500 "), std::string::npos) << response;
    EXPECT_TRUE(body_after_headers(response).empty()) << response;
}

TEST(LiteNginxRuntimeTest, HeadRequestToGzipLocationIsNotCompressed) {
    const std::string response =
            script_response_until_close("resp.sendJson(200, {a: 1});",
                                        "HEAD /x HTTP/1.1\r\n"
                                        "Host: localhost\r\n"
                                        "Accept-Encoding: gzip\r\n"
                                        "Connection: close\r\n\r\n",
                                        "gzip on;\n    gzip_types application/json;\n    gzip_min_length 1;");
    EXPECT_NE(response.find("HTTP/1.1 200 OK\r\n"), std::string::npos) << response;
    EXPECT_EQ(response.find("Content-Encoding:"), std::string::npos) << response;
    EXPECT_TRUE(body_after_headers(response).empty()) << response;
}

TEST(LiteNginxRuntimeTest, ConnectionServesAnotherRequestAfterHead) {
    TestScriptFile script("head_keepalive", "resp.sendJson(200, {a: 1});");
    ASSERT_TRUE(script.ok());
    const std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);
    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;
    server {
        server_name localhost;
        location /* {
            script_file SCRIPT_PATH;
        }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("SCRIPT_PATH"), sizeof("SCRIPT_PATH") - 1, script.path());
    auto config = ConfigLoader::load_from_string(config_text, "head_keepalive.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;
    auto runtime = RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;
    RuntimeHarness harness(*runtime);

    const int client = connect_client(harness.port());
    ASSERT_GE(client, 0);
    ASSERT_TRUE(send_all(client, "HEAD /x HTTP/1.1\r\nHost: localhost\r\n\r\n"));
    const std::string head = recv_until_contains(client, "\r\n\r\n");
    EXPECT_NE(head.find("HTTP/1.1 200 OK\r\n"), std::string::npos) << head;
    ASSERT_TRUE(send_all(client, kCloseRequest));
    const std::string response = recv_until_close(client);
    ::close(client);
    EXPECT_NE(response.find("HTTP/1.1 200 OK\r\n"), std::string::npos) << response;
    EXPECT_EQ(body_after_headers(response), R"({"a":1})");
}

struct LargeJsonOutcome {
    fiber::common::IoErr error = fiber::common::IoErr::None;
    int status_code = 0;
    std::string content_length;
    std::string body;
    bool body_complete = false;
};

enum class LargeJsonProtocol { Http2, Http3 };

// Runs one request to a TLS listener serving source, over HTTP/2 or HTTP/3.
LargeJsonOutcome fetch_large_json(LargeJsonProtocol protocol, const std::string &source,
                                  fiber::http::HttpMethod method = fiber::http::HttpMethod::Get,
                                  std::string_view locations = "location /* { script_file SCRIPT_PATH; }") {
    TestPemFile cert("large-json-cert", kSelfSignedCertPem);
    TestPemFile key("large-json-key", kSelfSignedKeyPem);
    TestScriptFile script("large_json_tls", source);
    if (!cert.ok() || !key.ok() || !script.ok()) {
        ADD_FAILURE() << "cannot write the test files";
        return {};
    }
    const bool http3 = protocol == LargeJsonProtocol::Http3;
    const std::uint16_t port = reserve_loopback_port();
    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT ssl HTTP3;
    server {
        server_name localhost;
        certificate CERT_FILE;
        certificate_key KEY_FILE;
        LOCATIONS
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("HTTP3"), sizeof("HTTP3") - 1, http3 ? "http3" : "");
    config_text.replace(config_text.find("CERT_FILE"), sizeof("CERT_FILE") - 1, cert.path());
    config_text.replace(config_text.find("KEY_FILE"), sizeof("KEY_FILE") - 1, key.path());
    config_text.replace(config_text.find("LOCATIONS"), sizeof("LOCATIONS") - 1, locations);
    if (const std::size_t pos = config_text.find("SCRIPT_PATH"); pos != std::string::npos) {
        config_text.replace(pos, sizeof("SCRIPT_PATH") - 1, script.path());
    }
    auto config = ConfigLoader::load_from_string(config_text, "large_json_tls.conf");
    if (!config.has_value()) {
        ADD_FAILURE() << config.error().message;
        return {};
    }
    auto runtime = RuntimeBuilder::build(*config);
    if (!runtime.has_value()) {
        ADD_FAILURE() << runtime.error().message;
        return {};
    }
    RuntimeHarness harness(*runtime);

    LargeJsonOutcome outcome;
    fiber::event::EventLoopGroup group(1);
    if (http3) {
        fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
        fiber::quic::QuicUdpEndpoint::EndpointOptions options;
        options.bind_addr = {fiber::net::IpAddress::loopback_v4(), 0};
        if (!endpoint.init(options)) {
            ADD_FAILURE() << "cannot bind the client endpoint";
            return {};
        }
        group.start();
        const fiber::net::SocketAddress server_addr{fiber::net::IpAddress::loopback_v4(), harness.port()};
        const std::string &cert_path = cert.path();
        std::promise<Http3GzipOutcome> promise;
        auto future = promise.get_future();
        fiber::async::spawn(group.at(0), [&]() {
            return run_http3_gzip_client(&endpoint, &server_addr, &cert_path, &promise, method);
        });
        if (future.wait_for(8s) == std::future_status::ready) {
            Http3GzipOutcome result = future.get();
            outcome = {.error = result.error,
                       .status_code = result.status_code,
                       .content_length = std::move(result.content_length),
                       .body = std::move(result.body),
                       .body_complete = result.body_complete};
        } else {
            ADD_FAILURE() << "HTTP/3 client timed out";
        }
        group.stop();
        group.join();
        return outcome;
    }
    group.start();
    std::promise<Http2GzipOutcome> promise;
    auto future = promise.get_future();
    fiber::async::spawn(group.at(0),
                        [&]() { return run_http2_gzip_client(&group.at(0), harness.port(), &promise, method); });
    if (future.wait_for(8s) == std::future_status::ready) {
        Http2GzipOutcome result = future.get();
        outcome = {.error = result.error,
                   .status_code = result.status_code,
                   .content_length = std::move(result.content_length),
                   .body = std::move(result.body),
                   .body_complete = result.body_complete};
    } else {
        ADD_FAILURE() << "HTTP/2 client timed out";
    }
    group.stop();
    group.join();
    return outcome;
}

class LiteNginxLargeJsonTest : public testing::TestWithParam<LargeJsonProtocol> {};

TEST_P(LiteNginxLargeJsonTest, LargeSendJsonArrivesWhole) {
    const LargeJsonOutcome outcome = fetch_large_json(GetParam(), send_json_rows_source(kLargeJsonRows));
    EXPECT_EQ(outcome.error, fiber::common::IoErr::None);
    EXPECT_EQ(outcome.status_code, 200);
    EXPECT_TRUE(outcome.content_length.empty()) << outcome.content_length;
    EXPECT_TRUE(outcome.body_complete);
    EXPECT_EQ(outcome.body, expected_json_rows(kLargeJsonRows));
}

TEST_P(LiteNginxLargeJsonTest, SendJsonFailureAfterTheFlushFailsTheStream) {
    const LargeJsonOutcome outcome = fetch_large_json(GetParam(), send_json_failing_late_source());
    EXPECT_EQ(outcome.status_code, 200);
    EXPECT_NE(outcome.error, fiber::common::IoErr::None);
    EXPECT_FALSE(outcome.body_complete);
}

TEST_P(LiteNginxLargeJsonTest, HeadRequestGetsHeadersWithNoBody) {
    for (const std::string &source: {std::string("resp.sendJson(200, {a: 1});"), std::string("return {a: 1};"),
                                     std::string("resp.send(200, \"text\");"), send_json_rows_source(kLargeJsonRows)}) {
        const LargeJsonOutcome outcome = fetch_large_json(GetParam(), source, fiber::http::HttpMethod::Head);
        EXPECT_EQ(outcome.error, fiber::common::IoErr::None) << source.substr(0, 60);
        EXPECT_EQ(outcome.status_code, 200) << source.substr(0, 60);
        EXPECT_TRUE(outcome.body.empty()) << source.substr(0, 60);
        EXPECT_TRUE(outcome.body_complete) << source.substr(0, 60);
    }
}

TEST_P(LiteNginxLargeJsonTest, ResponseWithoutContentDropsTheBody) {
    const std::pair<std::string, int> cases[] = {
            {"let x = 1;", 204},
            {"resp.send(204);", 204},
            {"resp.send(304);", 304},
            {"resp.sendJson(204, {a: 1});", 204},
            {"resp.sendJson(304, {a: 1});", 304},
    };
    for (const auto &[source, status]: cases) {
        const LargeJsonOutcome outcome = fetch_large_json(GetParam(), source);
        EXPECT_EQ(outcome.error, fiber::common::IoErr::None) << source;
        EXPECT_EQ(outcome.status_code, status) << source;
        EXPECT_TRUE(outcome.body.empty()) << source;
        EXPECT_TRUE(outcome.body_complete) << source;
    }
}

TEST_P(LiteNginxLargeJsonTest, HeadRequestToErrorPageGetsHeadersWithNoBody) {
    const std::string closed_upstream =
            "location /* { proxy_pass http://127.0.0.1:" + std::to_string(reserve_loopback_port()) + "; }";
    const std::pair<std::string_view, int> cases[] = {
            {"location /known { script_file SCRIPT_PATH; }", 404},
            {closed_upstream, 502},
    };
    for (const auto &[locations, status]: cases) {
        const LargeJsonOutcome outcome =
                fetch_large_json(GetParam(), "return 1;", fiber::http::HttpMethod::Head, locations);
        EXPECT_EQ(outcome.error, fiber::common::IoErr::None) << locations;
        EXPECT_EQ(outcome.status_code, status) << locations;
        EXPECT_TRUE(outcome.body.empty()) << locations;
        EXPECT_TRUE(outcome.body_complete) << locations;
    }
}

INSTANTIATE_TEST_SUITE_P(Protocols, LiteNginxLargeJsonTest,
                         testing::Values(LargeJsonProtocol::Http2, LargeJsonProtocol::Http3),
                         [](const testing::TestParamInfo<LargeJsonProtocol> &info) {
                             return info.param == LargeJsonProtocol::Http3 ? "Http3" : "Http2";
                         });

// A script that returns a Value is served as 200 + a JSON body encoding that value.
TEST(LiteNginxRuntimeTest, ScriptReturnValueServes200Json) {
    std::string response = run_script_result_response("return {a: 1, b: [2, 3]};");
    ASSERT_FALSE(response.empty()) << "no response";
    EXPECT_NE(response.find("HTTP/1.1 200 OK\r\n"), std::string::npos) << response;
    EXPECT_NE(response.find("application/json"), std::string::npos) << response;
    EXPECT_NE(response.find("\"a\":1"), std::string::npos) << response;
    EXPECT_NE(response.find("\"b\":[2,3]"), std::string::npos) << response;
}

// A script that ends without producing a value (bare `return;` / fall-through) is Void and
// served as 204 No Content.
TEST(LiteNginxRuntimeTest, ScriptReturnVoidServes204) {
    std::string response = run_script_result_response("var x = 42;");
    ASSERT_FALSE(response.empty()) << "no response";
    EXPECT_NE(response.find("HTTP/1.1 204 No Content\r\n"), std::string::npos) << response;
}

// An uncaught tagged TypeError (no heap payload) is served as 500 + {"error":"TypeError"}.
TEST(LiteNginxRuntimeTest, ScriptTaggedExceptionServes500JsonErrorName) {
    std::string response = run_script_result_response("hash.md5(123);");
    ASSERT_FALSE(response.empty()) << "no response";
    EXPECT_NE(response.find("HTTP/1.1 500"), std::string::npos) << response;
    EXPECT_NE(response.find("application/json"), std::string::npos) << response;
    EXPECT_NE(response.find("\"error\":\"TypeError\""), std::string::npos) << response;
}

// An uncaught heap exception (JSON.parse failure -> SyntaxError) is served as 500 + the
// exception's serialized form, which carries its name.
TEST(LiteNginxRuntimeTest, ScriptHeapExceptionServes500JsonWithName) {
    std::string response = run_script_result_response("JSON.parse(\"{bad\");");
    ASSERT_FALSE(response.empty()) << "no response";
    EXPECT_NE(response.find("HTTP/1.1 500"), std::string::npos) << response;
    EXPECT_NE(response.find("application/json"), std::string::npos) << response;
    EXPECT_NE(response.find("\"name\":\"SyntaxError\""), std::string::npos) << response;
}

TEST(LiteNginxRuntimeTest, ScriptFileLocationRejectsMissingFile) {
    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(R"(
worker_processes 1;
http {
    listen 127.0.0.1:8080;
    server {
        server_name localhost;
        location /* { script_file /tmp/lite_nginx_does_not_exist_999999.js; }
    }
}
)",
                                                                            "missing_script.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;

    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_FALSE(runtime.has_value());
    EXPECT_NE(runtime.error().message.find("script_file not found"), std::string::npos);
}

// A relative script_file (resolved against the config file's directory at parse time) is
// opened and compiled by RuntimeBuilder regardless of the process pwd. This exercises the
// full path-resolution + open + compile pipeline end to end via load_from_file.
TEST(LiteNginxRuntimeTest, RelativeScriptFileCompilesAfterResolution) {
    namespace fs = std::filesystem;
    const fs::path dir = fs::temp_directory_path() / "lite_nginx_rel_script_e2e";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir / "scripts", ec);
    {
        std::ofstream f(dir / "scripts" / "x.js", std::ios::binary | std::ios::trunc);
        f << "resp.sendJson(200, {msg: \"hello-relative\", path: req.getPath()});";
    }
    {
        std::ofstream f(dir / "main.conf", std::ios::binary | std::ios::trunc);
        f << R"(
worker_processes 1;
http {
    listen 127.0.0.1:8080;
    server { server_name localhost; location /* { script_file scripts/x.js; } }
}
)";
    }

    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_file((dir / "main.conf").string());
    ASSERT_TRUE(config.has_value()) << config.error().message;
    // Resolved to an absolute path under the config directory (not the bare "scripts/x.js").
    const auto &script_file = config->http.servers[0].locations[0].script_file;
    EXPECT_EQ(script_file.front(), '/') << script_file;
    EXPECT_NE(script_file.find("scripts/x.js"), std::string::npos) << script_file;

    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;
    ASSERT_EQ(runtime->servers[0].locations.size(), 1U);
    EXPECT_TRUE(runtime->servers[0].locations[0].script != nullptr);

    fs::remove_all(dir, ec);
}

TEST(LiteNginxRuntimeTest, ScriptFileAndProxyPassAreMutuallyExclusive) {
    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(R"(
worker_processes 1;
http {
    listen 127.0.0.1:8080;
    server {
        server_name localhost;
        location /* {
            proxy_pass http://127.0.0.1:9001;
            script_file /tmp/x.js;
        }
    }
}
)",
                                                                            "mutual_exclusive.conf");
    ASSERT_FALSE(config.has_value());
    EXPECT_NE(config.error().message.find("only one of proxy_pass, script_file, or static_file"), std::string::npos);
}

TEST(LiteNginxRuntimeTest, ScriptFileLocationResolvesPathVar) {
    const std::string script_path = "/tmp/lite_nginx_path_var_resolve_test.js";
    {
        std::ofstream file(script_path, std::ios::binary | std::ios::trunc);
        ASSERT_TRUE(file.good());
        // $path.id is validated at compile time against the route pattern /users/:id, and
        // resolved at request time from the matched path capture.
        file << "resp.sendJson(200, {id: $path.id, uri: $req.uri, method: $req.method});";
    }

    std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);

    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;
    server {
        server_name localhost;
        location /users/:id {
            script_file SCRIPT_PATH;
        }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("SCRIPT_PATH"), sizeof("SCRIPT_PATH") - 1, script_path);

    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(config_text, "path_var.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;

    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;
    ASSERT_TRUE(runtime->servers[0].locations[0].script != nullptr);
    ASSERT_TRUE(runtime->route_script_extension != nullptr);

    RuntimeHarness harness(*runtime);

    int client = connect_client(harness.port());
    ASSERT_GE(client, 0);

    const char request[] = "GET /users/42 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    ASSERT_EQ(::send(client, request, sizeof(request) - 1, 0), static_cast<ssize_t>(sizeof(request) - 1));

    std::string response = recv_http_response(client);
    ::close(client);

    EXPECT_NE(response.find("HTTP/1.1 200 OK\r\n"), std::string::npos) << response;
    EXPECT_NE(response.find("\"id\":\"42\""), std::string::npos) << response;
    EXPECT_NE(response.find("\"uri\":\"/users/42\""), std::string::npos) << response;
    EXPECT_NE(response.find("\"method\":\"GET\""), std::string::npos) << response;

    ::unlink(script_path.c_str());
}

TEST(LiteNginxRuntimeTest, ScriptFileLocationRejectsUnknownPathVar) {
    // $path.missing is not a capture of /users/:id, so the script must fail to compile at
    // runtime-build time with "constant not found".
    const std::string script_path = "/tmp/lite_nginx_path_var_unknown_test.js";
    {
        std::ofstream file(script_path, std::ios::binary | std::ios::trunc);
        ASSERT_TRUE(file.good());
        file << "resp.sendJson(200, $path.missing);";
    }

    std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);

    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;
    server {
        server_name localhost;
        location /users/:id {
            script_file SCRIPT_PATH;
        }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("SCRIPT_PATH"), sizeof("SCRIPT_PATH") - 1, script_path);

    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(config_text, "path_var_unknown.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;

    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_FALSE(runtime.has_value());
    EXPECT_NE(runtime.error().message.find("constant not found"), std::string::npos) << runtime.error().message;

    ::unlink(script_path.c_str());
}

TEST(LiteNginxRuntimeTest, AccessLogConstantsDoNotLeakIntoRouteScripts) {
    const std::string script_path = "/tmp/lite_nginx_access_scope_test.js";
    {
        std::ofstream file(script_path, std::ios::binary | std::ios::trunc);
        ASSERT_TRUE(file.good());
        file << "resp.sendJson(200, $access.status);";
    }

    std::string config_text = R"(
http {
    listen 127.0.0.1:8080;
    access_log test.access "status=${$access.status}";
    server {
        server_name localhost;
        location /* { script_file SCRIPT_PATH; }
    }
}
)";
    config_text.replace(config_text.find("SCRIPT_PATH"), sizeof("SCRIPT_PATH") - 1, script_path);

    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(config_text, "access_scope.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;
    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_FALSE(runtime.has_value());
    EXPECT_NE(runtime.error().message.find("constant not found"), std::string::npos);

    ::unlink(script_path.c_str());
}

// A bare `location /foo` (no `:param`/`*`) matches exactly that path -- it is NOT a prefix.
// `/foo` hits the script; `/foo/bar` matches no location and returns 404.
TEST(LiteNginxRuntimeTest, ScriptFileLocationBarePatternMatchesExactly) {
    const std::string script_path = "/tmp/lite_nginx_bare_pattern_exact_test.js";
    {
        std::ofstream file(script_path, std::ios::binary | std::ios::trunc);
        ASSERT_TRUE(file.good());
        file << "resp.sendJson(200, {hit: \"foo\"});";
    }

    std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);

    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;
    server {
        server_name localhost;
        location /foo {
            script_file SCRIPT_PATH;
        }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("SCRIPT_PATH"), sizeof("SCRIPT_PATH") - 1, script_path);

    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(config_text, "bare_pattern.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;

    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;

    RuntimeHarness harness(*runtime);

    // /foo matches the bare static location exactly.
    int client = connect_client(harness.port());
    ASSERT_GE(client, 0);
    const char foo_request[] = "GET /foo HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    ASSERT_EQ(::send(client, foo_request, sizeof(foo_request) - 1, 0), static_cast<ssize_t>(sizeof(foo_request) - 1));
    std::string foo_response = recv_http_response(client);
    ::close(client);
    EXPECT_NE(foo_response.find("HTTP/1.1 200 OK\r\n"), std::string::npos) << foo_response;
    EXPECT_NE(foo_response.find("\"hit\":\"foo\""), std::string::npos) << foo_response;

    // /foo/bar does not match /foo (exact, not prefix) and there is no catch-all -> 404.
    client = connect_client(harness.port());
    ASSERT_GE(client, 0);
    const char sub_request[] = "GET /foo/bar HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    ASSERT_EQ(::send(client, sub_request, sizeof(sub_request) - 1, 0), static_cast<ssize_t>(sizeof(sub_request) - 1));
    std::string sub_response = recv_http_response(client);
    ::close(client);
    EXPECT_NE(sub_response.find("HTTP/1.1 404"), std::string::npos) << sub_response;

    ::unlink(script_path.c_str());
}

// `location /` matches only the root path `/` -- it is NOT a catch-all (use `/*` for
// that). Locks the absence of the old `/` -> `/*` rewrite.
TEST(LiteNginxRuntimeTest, LocationRootPatternMatchesOnlyRoot) {
    const std::string script_path = "/tmp/lite_nginx_root_pattern_exact_test.js";
    {
        std::ofstream file(script_path, std::ios::binary | std::ios::trunc);
        ASSERT_TRUE(file.good());
        file << "resp.sendJson(200, {hit: \"root\"});";
    }

    std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);

    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;
    server {
        server_name localhost;
        location / {
            script_file SCRIPT_PATH;
        }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("SCRIPT_PATH"), sizeof("SCRIPT_PATH") - 1, script_path);

    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(config_text, "root_pattern.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;

    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;

    RuntimeHarness harness(*runtime);

    // / matches the root location exactly.
    int client = connect_client(harness.port());
    ASSERT_GE(client, 0);
    const char root_request[] = "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    ASSERT_EQ(::send(client, root_request, sizeof(root_request) - 1, 0),
              static_cast<ssize_t>(sizeof(root_request) - 1));
    std::string root_response = recv_http_response(client);
    ::close(client);
    EXPECT_NE(root_response.find("HTTP/1.1 200 OK\r\n"), std::string::npos) << root_response;
    EXPECT_NE(root_response.find("\"hit\":\"root\""), std::string::npos) << root_response;

    // /anything does not match / (exact, not catch-all) -> 404.
    client = connect_client(harness.port());
    ASSERT_GE(client, 0);
    const char sub_request[] = "GET /anything HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    ASSERT_EQ(::send(client, sub_request, sizeof(sub_request) - 1, 0), static_cast<ssize_t>(sizeof(sub_request) - 1));
    std::string sub_response = recv_http_response(client);
    ::close(client);
    EXPECT_NE(sub_response.find("HTTP/1.1 404"), std::string::npos) << sub_response;

    ::unlink(script_path.c_str());
}

// vars.js (shipped under conf/scripts/) demonstrates all five route-variable constants
// ($path/$query/$header/$cookie/$req) on a /api/:id route. This loads the actual shipped
// file -- not a /tmp copy -- so it cannot bit-rot, and asserts every namespace end to end
// including the absent -> null contract.
TEST(LiteNginxRuntimeTest, ScriptFileVarsJsRouteVariables) {
    const std::string vars_js = std::string(FIBER_LITE_NGINX_SOURCE_DIR) + "/conf/scripts/vars.js";

    std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);

    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;
    server {
        server_name localhost;
        location /api/:id {
            script_file VARS_JS;
        }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("VARS_JS"), sizeof("VARS_JS") - 1, vars_js);

    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(config_text, "vars_js.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;

    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;

    RuntimeHarness harness(*runtime);

    // Present values across all five namespaces.
    {
        int client = connect_client(harness.port());
        ASSERT_GE(client, 0);
        const char request[] = "GET /api/42?src=web HTTP/1.1\r\n"
                               "Host: localhost\r\n"
                               "X-Forwarded-For: 1.2.3.4\r\n"
                               "Cookie: session=abc\r\n"
                               "Connection: close\r\n"
                               "\r\n";
        ASSERT_EQ(::send(client, request, sizeof(request) - 1, 0), static_cast<ssize_t>(sizeof(request) - 1));
        std::string response = recv_http_response(client);
        ::close(client);

        EXPECT_NE(response.find("HTTP/1.1 200 OK\r\n"), std::string::npos) << response;
        EXPECT_NE(response.find("\"id\":\"42\""), std::string::npos) << response; // $path
        EXPECT_NE(response.find("\"src\":\"web\""), std::string::npos) << response; // $query
        EXPECT_NE(response.find("\"clientIp\":\"1.2.3.4\""), std::string::npos) << response; // $header (-/_ fold)
        EXPECT_NE(response.find("\"session\":\"abc\""), std::string::npos) << response; // $cookie
        EXPECT_NE(response.find("\"uri\":\"/api/42?src=web\""), std::string::npos) << response; // $req.uri
        EXPECT_NE(response.find("\"method\":\"GET\""), std::string::npos) << response; // $req.method
        EXPECT_NE(response.find("\"path\":\"/api/42\""), std::string::npos) << response; // $req.path
        EXPECT_NE(response.find("\"queryStr\":\"src=web\""), std::string::npos) << response; // $req.query
        EXPECT_NE(response.find("\"host\":\"localhost\""), std::string::npos) << response; // $req.host
    }

    // Absent -> null (not error, not undefined): $query/$header/$cookie missing; $req.query
    // is the empty raw query string.
    {
        int client = connect_client(harness.port());
        ASSERT_GE(client, 0);
        const char request[] = "GET /api/7 HTTP/1.1\r\n"
                               "Host: localhost\r\n"
                               "Connection: close\r\n"
                               "\r\n";
        ASSERT_EQ(::send(client, request, sizeof(request) - 1, 0), static_cast<ssize_t>(sizeof(request) - 1));
        std::string response = recv_http_response(client);
        ::close(client);

        EXPECT_NE(response.find("HTTP/1.1 200 OK\r\n"), std::string::npos) << response;
        EXPECT_NE(response.find("\"id\":\"7\""), std::string::npos) << response;
        EXPECT_NE(response.find("\"src\":null"), std::string::npos) << response;
        EXPECT_NE(response.find("\"clientIp\":null"), std::string::npos) << response;
        EXPECT_NE(response.find("\"session\":null"), std::string::npos) << response;
        EXPECT_NE(response.find("\"uri\":\"/api/7\""), std::string::npos) << response;
        EXPECT_NE(response.find("\"method\":\"GET\""), std::string::npos) << response;
        EXPECT_NE(response.find("\"path\":\"/api/7\""), std::string::npos) << response;
        EXPECT_NE(response.find("\"queryStr\":\"\""), std::string::npos) << response;
        EXPECT_NE(response.find("\"host\":\"localhost\""), std::string::npos) << response;
    }
}

// `directive svc = http "@backend"; svc.request({...})` issues an upstream request and returns
// {status, headers?, body}.
TEST(LiteNginxRuntimeTest, HttpRequestFetchesUpstreamResponse) {
    const std::string script_path = "/tmp/lite_nginx_http_request_test.js";
    {
        std::ofstream file(script_path, std::ios::binary | std::ios::trunc);
        ASSERT_TRUE(file.good());
        file << "directive svc = http \"@backend\";\n"
                "let r = svc.request({path: \"/x\", includeHeaders: true});\n"
                "resp.sendJson(200, {status: r.status, headers: r.headers});";
    }

    std::promise<std::string> upstream_request;
    auto upstream_future = upstream_request.get_future();
    SingleRequestUpstream upstream("HTTP/1.1 200 OK\r\nContent-Length: 7\r\nContent-Type: text/plain\r\n\r\nproxied",
                                   &upstream_request);
    ASSERT_NE(upstream.port(), 0);

    std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);

    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;
    connection_pool { keepalive_size 8; keepalive_timeout 30s; }
    upstream backend { server 127.0.0.1:UPSTREAM_PORT; }
    server {
        server_name localhost;
        location /* { script_file SCRIPT_PATH; }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("UPSTREAM_PORT"), sizeof("UPSTREAM_PORT") - 1,
                        std::to_string(upstream.port()));
    config_text.replace(config_text.find("SCRIPT_PATH"), sizeof("SCRIPT_PATH") - 1, script_path);

    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(config_text, "http_request.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;

    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;

    RuntimeHarness harness(*runtime);

    int client = connect_client(harness.port());
    ASSERT_GE(client, 0);

    const char request[] = "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    ASSERT_EQ(::send(client, request, sizeof(request) - 1, 0), static_cast<ssize_t>(sizeof(request) - 1));

    std::string response = recv_http_response(client);
    ::close(client);

    ASSERT_EQ(upstream_future.wait_for(3s), std::future_status::ready);
    std::string proxied_request = upstream_future.get();

    EXPECT_NE(response.find("HTTP/1.1 200 OK\r\n"), std::string::npos) << response;
    EXPECT_NE(response.find("\"status\":200"), std::string::npos) << response;
    EXPECT_NE(response.find("\"Content-Type\":\"text/plain\""), std::string::npos) << response;
    EXPECT_NE(proxied_request.find("GET /x HTTP/1.1"), std::string::npos) << proxied_request;
    // No Host in options.headers: the named upstream's name is the default, as for proxy_pass.
    EXPECT_NE(proxied_request.find("\r\nHost: backend\r\n"), std::string::npos) << proxied_request;

    ::unlink(script_path.c_str());
}

// A response body beyond options.maxResponseSize surfaces as a catchable script error
// instead of buffering an unbounded upstream body into host memory.
TEST(LiteNginxRuntimeTest, HttpRequestRejectsOversizedResponseBody) {
    const std::string script_path = "/tmp/lite_nginx_http_request_maxsize_test.js";
    {
        std::ofstream file(script_path, std::ios::binary | std::ios::trunc);
        ASSERT_TRUE(file.good());
        file << "directive svc = http \"@backend\";\n"
                "let r = svc.request({path: \"/x\", maxResponseSize: 16});\n"
                "resp.sendJson(200, {status: r.status});";
    }

    std::string canned = "HTTP/1.1 200 OK\r\nContent-Length: 64\r\n\r\n";
    canned.append(64, 'x');
    SingleRequestUpstream upstream(canned, nullptr);
    ASSERT_NE(upstream.port(), 0);

    std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);

    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;
    upstream backend { server 127.0.0.1:UPSTREAM_PORT; }
    server {
        server_name localhost;
        location /* { script_file SCRIPT_PATH; }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("UPSTREAM_PORT"), sizeof("UPSTREAM_PORT") - 1,
                        std::to_string(upstream.port()));
    config_text.replace(config_text.find("SCRIPT_PATH"), sizeof("SCRIPT_PATH") - 1, script_path);

    auto config = ConfigLoader::load_from_string(config_text, "http_request_maxsize.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;
    auto runtime = RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;

    RuntimeHarness harness(*runtime);
    int client = connect_client(harness.port());
    ASSERT_GE(client, 0);

    const char request[] = "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    ASSERT_EQ(::send(client, request, sizeof(request) - 1, 0), static_cast<ssize_t>(sizeof(request) - 1));

    const std::string response = recv_http_response(client);
    ::close(client);
    ::unlink(script_path.c_str());

    // The uncaught script exception renders as 500 {"error": ...}.
    EXPECT_NE(response.find("HTTP/1.1 500 Internal Server Error\r\n"), std::string::npos) << response;
    EXPECT_NE(response.find("maxResponseSize"), std::string::npos) << response;
}

// An upstream dripping informational responses forever gets cut after a bounded
// run instead of pinning the script coroutine indefinitely.
TEST(LiteNginxRuntimeTest, HttpRequestRejectsInformationalResponseDrip) {
    const std::string script_path = "/tmp/lite_nginx_http_request_1xx_test.js";
    {
        std::ofstream file(script_path, std::ios::binary | std::ios::trunc);
        ASSERT_TRUE(file.good());
        file << "directive svc = http \"@backend\";\n"
                "let r = svc.request({path: \"/x\"});\n"
                "resp.sendJson(200, {status: r.status});";
    }

    std::string canned;
    for (int i = 0; i < 20; ++i) {
        canned += "HTTP/1.1 103 Early Hints\r\n\r\n";
    }
    SingleRequestUpstream upstream(canned, nullptr);
    ASSERT_NE(upstream.port(), 0);

    std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);

    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;
    upstream backend { server 127.0.0.1:UPSTREAM_PORT; }
    server {
        server_name localhost;
        location /* { script_file SCRIPT_PATH; }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("UPSTREAM_PORT"), sizeof("UPSTREAM_PORT") - 1,
                        std::to_string(upstream.port()));
    config_text.replace(config_text.find("SCRIPT_PATH"), sizeof("SCRIPT_PATH") - 1, script_path);

    auto config = ConfigLoader::load_from_string(config_text, "http_request_1xx.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;
    auto runtime = RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;

    RuntimeHarness harness(*runtime);
    int client = connect_client(harness.port());
    ASSERT_GE(client, 0);

    const char request[] = "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    ASSERT_EQ(::send(client, request, sizeof(request) - 1, 0), static_cast<ssize_t>(sizeof(request) - 1));

    const std::string response = recv_http_response(client);
    ::close(client);
    ::unlink(script_path.c_str());

    EXPECT_NE(response.find("HTTP/1.1 500 Internal Server Error\r\n"), std::string::npos) << response;
    EXPECT_NE(response.find("too many informational responses"), std::string::npos) << response;
}

// options.headers.Host wins over the default Host, matching proxy_set_header Host semantics.
TEST(LiteNginxRuntimeTest, HttpRequestHonoursExplicitHostHeader) {
    const std::string script_path = "/tmp/lite_nginx_http_request_host_test.js";
    {
        std::ofstream file(script_path, std::ios::binary | std::ios::trunc);
        ASSERT_TRUE(file.good());
        file << "directive svc = http \"@backend\";\n"
                "let r = svc.request({path: \"/x\", headers: {host: \"override.test\"}});\n"
                "resp.sendJson(200, {status: r.status});";
    }

    std::promise<std::string> upstream_request;
    auto upstream_future = upstream_request.get_future();
    SingleRequestUpstream upstream("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: text/plain\r\n\r\nok",
                                   &upstream_request);
    ASSERT_NE(upstream.port(), 0);

    std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);

    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;
    upstream backend { server 127.0.0.1:UPSTREAM_PORT; }
    server {
        server_name localhost;
        location /* { script_file SCRIPT_PATH; }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("UPSTREAM_PORT"), sizeof("UPSTREAM_PORT") - 1,
                        std::to_string(upstream.port()));
    config_text.replace(config_text.find("SCRIPT_PATH"), sizeof("SCRIPT_PATH") - 1, script_path);

    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(config_text, "http_request_host.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;
    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;

    RuntimeHarness harness(*runtime);
    int client = connect_client(harness.port());
    ASSERT_GE(client, 0);
    const char request[] = "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    ASSERT_EQ(::send(client, request, sizeof(request) - 1, 0), static_cast<ssize_t>(sizeof(request) - 1));
    std::string response = recv_http_response(client);
    ::close(client);

    ASSERT_EQ(upstream_future.wait_for(3s), std::future_status::ready);
    const std::string proxied_request = upstream_future.get();
    EXPECT_NE(response.find("\"status\":200"), std::string::npos) << response;
    EXPECT_NE(proxied_request.find("\r\nhost: override.test\r\n"), std::string::npos) << proxied_request;
    EXPECT_EQ(proxied_request.find("Host: backend"), std::string::npos) << proxied_request;

    ::unlink(script_path.c_str());
}

// `directive svc = http "@backend"; svc.proxyPass({})` forwards the inbound request to the
// upstream and copies the upstream response back to the client.
TEST(LiteNginxRuntimeTest, HttpProxyPassForwardsRequestAndResponse) {
    const std::string script_path = "/tmp/lite_nginx_http_proxy_pass_test.js";
    {
        std::ofstream file(script_path, std::ios::binary | std::ios::trunc);
        ASSERT_TRUE(file.good());
        file << "directive svc = http \"@backend\";\n"
                "svc.proxyPass({});";
    }

    std::promise<std::string> upstream_request;
    auto upstream_future = upstream_request.get_future();
    SingleRequestUpstream upstream("HTTP/1.1 200 OK\r\nContent-Length: 7\r\nContent-Type: text/plain\r\n\r\nproxied",
                                   &upstream_request);
    ASSERT_NE(upstream.port(), 0);

    std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);

    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;
    connection_pool { keepalive_size 8; keepalive_timeout 30s; }
    upstream backend { server 127.0.0.1:UPSTREAM_PORT; }
    server {
        server_name localhost;
        location /* {
            client_max_body_size 5;
            gzip on;
            gzip_types text/plain;
            gzip_min_length 1;
            script_file SCRIPT_PATH;
        }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("UPSTREAM_PORT"), sizeof("UPSTREAM_PORT") - 1,
                        std::to_string(upstream.port()));
    config_text.replace(config_text.find("SCRIPT_PATH"), sizeof("SCRIPT_PATH") - 1, script_path);

    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(config_text, "http_proxy_pass.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;

    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;

    RuntimeHarness harness(*runtime);

    int client = connect_client(harness.port());
    ASSERT_GE(client, 0);

    const char headers[] = "POST /api/42 HTTP/1.1\r\n"
                           "Host: localhost\r\n"
                           "Accept-Encoding: gzip\r\n"
                           "Expect: 100-continue\r\n"
                           "Content-Length: 5\r\n"
                           "Connection: close\r\n"
                           "\r\n";
    ASSERT_EQ(::send(client, headers, sizeof(headers) - 1, 0), static_cast<ssize_t>(sizeof(headers) - 1));
    const std::string informational = recv_until_contains(client, "\r\n\r\n");
    ASSERT_EQ(informational, "HTTP/1.1 100 Continue\r\n\r\n");
    ASSERT_TRUE(send_all(client, "hello"));

    std::string response = recv_until_close(client);
    ::close(client);

    ASSERT_EQ(upstream_future.wait_for(3s), std::future_status::ready);
    std::string proxied_request = upstream_future.get();

    EXPECT_NE(response.find("HTTP/1.1 200 OK\r\n"), std::string::npos) << response;
    EXPECT_NE(response.find("Content-Encoding: gzip\r\n"), std::string::npos) << response;
    const std::string compressed = decode_chunked_body(response);
    ASSERT_FALSE(compressed.empty());
    EXPECT_EQ(gunzip_body(compressed), "proxied");
    EXPECT_NE(proxied_request.find("POST /api/42 HTTP/1.1"), std::string::npos) << proxied_request;
    EXPECT_NE(proxied_request.find("\r\n\r\nhello"), std::string::npos) << proxied_request;
    EXPECT_EQ(proxied_request.find("Expect:"), std::string::npos) << proxied_request;

    ::unlink(script_path.c_str());
}

TEST(LiteNginxRuntimeTest, HttpProxyPassFlushControlsResponseBodyBuffering) {
    struct TestCase {
        std::string_view options;
        bool expect_first_body_before_tail;
    };
    constexpr std::array<TestCase, 3> cases{{
            {.options = "{}", .expect_first_body_before_tail = false},
            {.options = "{flush: false}", .expect_first_body_before_tail = false},
            {.options = "{flush: true}", .expect_first_body_before_tail = true},
    }};

    for (const TestCase &test: cases) {
        SCOPED_TRACE(test.options);
        StagedProxyPassOutcome outcome = run_staged_proxy_pass(test.options);

        ASSERT_TRUE(outcome.error.empty()) << outcome.error;
        EXPECT_EQ(outcome.first_body_arrived_before_tail, test.expect_first_body_before_tail);
        EXPECT_NE(outcome.response.find("HTTP/1.1 200 OK\r\n"), std::string::npos) << outcome.response;
        EXPECT_NE(outcome.response.find("first"), std::string::npos) << outcome.response;
        EXPECT_NE(outcome.response.find("second"), std::string::npos) << outcome.response;
    }
}

// The staged upstream pauses mid-body for 500 ms, well past the timeout given here. A body may
// pause longer than it took to reach the upstream, so that timeout does not bound it.
TEST(LiteNginxRuntimeTest, HttpProxyPassResponseBodyMayPausePastAShortTimeout) {
    StagedProxyPassOutcome outcome = run_staged_proxy_pass("{timeout: 100}");
    EXPECT_TRUE(outcome.error.empty()) << outcome.error;
    EXPECT_NE(outcome.response.find("HTTP/1.1 200"), std::string::npos) << outcome.response;
    EXPECT_NE(outcome.response.find("firstsecond"), std::string::npos) << outcome.response;
}

TEST(LiteNginxRuntimeTest, HttpProxyPassFlushControlsGzipSyncFlush) {
    struct TestCase {
        std::string_view options;
        bool expect_first_body_before_tail;
    };
    constexpr std::array<TestCase, 2> cases{{
            {.options = "{flush: false}", .expect_first_body_before_tail = false},
            {.options = "{flush: true}", .expect_first_body_before_tail = true},
    }};

    for (const TestCase &test: cases) {
        SCOPED_TRACE(test.options);
        StagedProxyPassOutcome outcome = run_staged_proxy_pass(test.options, true);

        ASSERT_TRUE(outcome.error.empty()) << outcome.error;
        EXPECT_EQ(outcome.first_body_arrived_before_tail, test.expect_first_body_before_tail);
        EXPECT_NE(outcome.response.find("Content-Encoding: gzip\r\n"), std::string::npos) << outcome.response;
        EXPECT_NE(outcome.response.find("Transfer-Encoding: chunked\r\n"), std::string::npos) << outcome.response;
        const std::string compressed = decode_chunked_body(outcome.response);
        ASSERT_FALSE(compressed.empty());
        EXPECT_EQ(gunzip_body(compressed), "firstsecond");
    }
}

TEST(LiteNginxRuntimeTest, ProxyBufferingOffSyncFlushesChunkedUpstreamGzipResponse) {
    for (const bool buffering: {true, false}) {
        SCOPED_TRACE(buffering ? "proxy_buffering on" : "proxy_buffering off");
        StagedProxyPassOutcome outcome = run_staged_direct_chunked_proxy(buffering);

        ASSERT_TRUE(outcome.error.empty()) << outcome.error;
        EXPECT_EQ(outcome.first_body_arrived_before_tail, !buffering);
        EXPECT_NE(outcome.response.find("Content-Encoding: gzip\r\n"), std::string::npos) << outcome.response;
        EXPECT_NE(outcome.response.find("Transfer-Encoding: chunked\r\n"), std::string::npos) << outcome.response;
        EXPECT_EQ(outcome.response.find("Content-Length:"), std::string::npos) << outcome.response;
        const std::string compressed = decode_chunked_body(outcome.response);
        ASSERT_FALSE(compressed.empty());
        EXPECT_EQ(gunzip_body(compressed), "firstsecond");
    }
}

TEST(LiteNginxRuntimeTest, HttpProxyPassCompletesZeroLengthResponseWithoutBodyWrite) {
    TestScriptFile script("http_proxy_pass_empty", "directive svc = http \"@backend\";\nsvc.proxyPass({});");
    ASSERT_TRUE(script.ok());

    std::promise<std::string> upstream_request;
    auto upstream_future = upstream_request.get_future();
    SingleRequestUpstream upstream("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", &upstream_request);
    ASSERT_NE(upstream.port(), 0);

    const std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);
    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;
    connection_pool { keepalive_size 8; keepalive_timeout 30s; }
    upstream backend { server 127.0.0.1:UPSTREAM_PORT; }
    server {
        server_name localhost;
        location /* { script_file SCRIPT_PATH; }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("UPSTREAM_PORT"), sizeof("UPSTREAM_PORT") - 1,
                        std::to_string(upstream.port()));
    config_text.replace(config_text.find("SCRIPT_PATH"), sizeof("SCRIPT_PATH") - 1, script.path());

    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(config_text, "empty_proxy_pass.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;
    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;

    RuntimeHarness harness(*runtime);
    const int client = connect_client(harness.port());
    ASSERT_GE(client, 0);
    const std::string_view request = "GET /empty HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    ASSERT_TRUE(send_all(client, request));

    const std::string response = recv_http_response(client);
    ::close(client);

    ASSERT_EQ(upstream_future.wait_for(3s), std::future_status::ready);
    EXPECT_NE(response.find("HTTP/1.1 200 OK\r\n"), std::string::npos) << response;
    EXPECT_NE(response.find("Content-Length: 0\r\n"), std::string::npos) << response;
    EXPECT_EQ(response.find("500"), std::string::npos) << response;
}

// `directive svc = http "https://127.0.0.1:PORT";` cannot bind: an https URL target needs a host
// name for SNI, so the directive is rejected at script compile time rather than at request time.
TEST(LiteNginxRuntimeTest, HttpDirectiveRejectsHttpsIpLiteralUrlTarget) {
    const std::string script_path = "/tmp/lite_nginx_https_literal_directive_test.js";
    {
        std::ofstream file(script_path, std::ios::binary | std::ios::trunc);
        ASSERT_TRUE(file.good());
        file << "directive svc = http \"https://127.0.0.1:8443\";\n"
                "let r = svc.request({path: \"/x\"});\n"
                "resp.sendJson(200, {status: r.status});";
    }

    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:18080;
    server {
        server_name localhost;
        location /* { script_file SCRIPT_PATH; }
    }
}
)";
    config_text.replace(config_text.find("SCRIPT_PATH"), sizeof("SCRIPT_PATH") - 1, script_path);

    auto config =
            fiber::lite_nginx::config::ConfigLoader::load_from_string(config_text, "https_literal_directive.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;
    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_FALSE(runtime.has_value());
    EXPECT_NE(runtime.error().message.find("directive not found"), std::string::npos) << runtime.error().message;
    ::unlink(script_path.c_str());
}

// `directive svc = http "http://127.0.0.1:PORT";` binds a script handle to an ad-hoc IP-literal URL
// target; svc.request then resolves to the bound target.
TEST(LiteNginxRuntimeTest, HttpDirectiveBindsUrlTarget) {
    const std::string script_path = "/tmp/lite_nginx_http_directive_test.js";
    {
        std::ofstream file(script_path, std::ios::binary | std::ios::trunc);
        ASSERT_TRUE(file.good());
        file << "directive svc = http \"http://127.0.0.1:UPSTREAM_PORT\";\n"
                "let r = svc.request({path: \"/x\"});\n"
                "resp.sendJson(200, {status: r.status});";
    }

    std::promise<std::string> upstream_request;
    auto upstream_future = upstream_request.get_future();
    SingleRequestUpstream upstream("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: text/plain\r\n\r\nok",
                                   &upstream_request);
    ASSERT_NE(upstream.port(), 0);

    std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);

    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;
    connection_pool { keepalive_size 8; keepalive_timeout 30s; }
    server {
        server_name localhost;
        location /* { script_file SCRIPT_PATH; }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("SCRIPT_PATH"), sizeof("SCRIPT_PATH") - 1, script_path);

    // Substitute the upstream port into the script (the directive binds to the URL literal).
    {
        std::ofstream file(script_path, std::ios::binary | std::ios::trunc);
        ASSERT_TRUE(file.good());
        file << "directive svc = http \"http://127.0.0.1:" << upstream.port()
             << "\";\n"
                "let r = svc.request({path: \"/x\"});\n"
                "resp.sendJson(200, {status: r.status});";
    }

    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(config_text, "http_directive.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;

    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;

    RuntimeHarness harness(*runtime);

    int client = connect_client(harness.port());
    ASSERT_GE(client, 0);

    const char request[] = "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    ASSERT_EQ(::send(client, request, sizeof(request) - 1, 0), static_cast<ssize_t>(sizeof(request) - 1));

    std::string response = recv_http_response(client);
    ::close(client);

    ASSERT_EQ(upstream_future.wait_for(3s), std::future_status::ready);
    std::string proxied_request = upstream_future.get();

    EXPECT_NE(response.find("HTTP/1.1 200 OK\r\n"), std::string::npos) << response;
    EXPECT_NE(response.find("\"status\":200"), std::string::npos) << response;
    EXPECT_NE(proxied_request.find("GET /x HTTP/1.1"), std::string::npos) << proxied_request;
    // Default Host for a URL target is its authority; the non-default port is kept.
    EXPECT_NE(proxied_request.find("\r\nHost: 127.0.0.1:" + std::to_string(upstream.port()) + "\r\n"),
              std::string::npos)
            << proxied_request;

    ::unlink(script_path.c_str());
}

// ${...} proxy_set_header values compile with the runtime's route extension.
TEST(LiteNginxRuntimeTest, ProxySetHeaderTemplateCompiles) {
    std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);

    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;
    server {
        server_name localhost;
        location / {
            proxy_pass http://127.0.0.1:9001;
            proxy_set_header X-Original-Host "${$header.host}";
            proxy_set_header X-Static "literal";
        }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));

    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(config_text, "tmpl_compile.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;

    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;

    const auto &loc = runtime->servers[0].locations[0];
    ASSERT_EQ(loc.set_headers.size(), 2U);
    EXPECT_EQ(loc.set_headers[0].name, "X-Original-Host");
    EXPECT_EQ(loc.set_headers[1].name, "X-Static");
    // Template header has a compiled script; static header does not.
    EXPECT_TRUE(loc.set_headers[0].template_script != nullptr);
    EXPECT_TRUE(loc.set_headers[1].template_script == nullptr);
    EXPECT_FALSE(loc.set_headers[0].template_script->contains_async());
}

// $path.<unknown> in a template is a compile-time error (the name is not a route capture).
TEST(LiteNginxRuntimeTest, ProxySetHeaderTemplateRejectsUnknownPathVar) {
    std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);

    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;
    server {
        server_name localhost;
        location /users/:id {
            proxy_pass http://127.0.0.1:9001;
            proxy_set_header X "${$path.missing}";
        }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));

    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(config_text, "tmpl_bad_path.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;

    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_FALSE(runtime.has_value());
    EXPECT_NE(runtime.error().message.find("constant not found"), std::string::npos) << runtime.error().message;
}

// End-to-end: ${$header.host} evaluates per request from the inbound Host header and is sent
// to the upstream as the templated header value.
TEST(LiteNginxRuntimeTest, ProxySetHeaderTemplateEvaluatesPerRequest) {
    std::promise<std::string> upstream_request;
    auto upstream_future = upstream_request.get_future();
    SingleRequestUpstream upstream("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", &upstream_request);
    ASSERT_NE(upstream.port(), 0);

    std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);

    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;
    server {
        server_name localhost;
        location / {
            proxy_pass http://127.0.0.1:UPSTREAM_PORT;
            proxy_set_header X-Original-Host "${$header.host}";
        }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("UPSTREAM_PORT"), sizeof("UPSTREAM_PORT") - 1,
                        std::to_string(upstream.port()));

    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(config_text, "tmpl_eval.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;

    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;

    RuntimeHarness harness(*runtime);

    int client = connect_client(harness.port());
    ASSERT_GE(client, 0);

    const char request[] = "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";
    ASSERT_EQ(::send(client, request, sizeof(request) - 1, 0), static_cast<ssize_t>(sizeof(request) - 1));

    std::string response = recv_http_response(client);
    ::close(client);

    ASSERT_EQ(upstream_future.wait_for(3s), std::future_status::ready);
    std::string proxied_request = upstream_future.get();

    EXPECT_NE(response.find("HTTP/1.1 200 OK\r\n"), std::string::npos) << response;
    EXPECT_NE(proxied_request.find("X-Original-Host: example.com\r\n"), std::string::npos) << proxied_request;
}

TEST(LiteNginxRuntimeTest, ProxySetHeaderTemplateDistinguishesReqHostFromRawHeaderHost) {
    std::promise<std::string> upstream_request;
    auto upstream_future = upstream_request.get_future();
    SingleRequestUpstream upstream("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", &upstream_request);
    ASSERT_NE(upstream.port(), 0);

    std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);

    std::string config_text = R"(
worker_processes 1;
http {
    listen 127.0.0.1:LISTEN_PORT;
    server {
        server_name localhost;
        location / {
            proxy_pass http://127.0.0.1:UPSTREAM_PORT;
            proxy_set_header X-Normalized-Host "${$req.host}";
            proxy_set_header X-Raw-Host "${$header.host}";
        }
    }
}
)";
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("UPSTREAM_PORT"), sizeof("UPSTREAM_PORT") - 1,
                        std::to_string(upstream.port()));

    auto config = fiber::lite_nginx::config::ConfigLoader::load_from_string(config_text, "tmpl_req_host.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;

    auto runtime = fiber::lite_nginx::runtime::RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;

    RuntimeHarness harness(*runtime);

    int client = connect_client(harness.port());
    ASSERT_GE(client, 0);

    const char request[] = "GET / HTTP/1.1\r\nHost: Example.COM.:8080\r\nConnection: close\r\n\r\n";
    ASSERT_EQ(::send(client, request, sizeof(request) - 1, 0), static_cast<ssize_t>(sizeof(request) - 1));

    std::string response = recv_http_response(client);
    ::close(client);

    ASSERT_EQ(upstream_future.wait_for(3s), std::future_status::ready);
    std::string proxied_request = upstream_future.get();

    EXPECT_NE(response.find("HTTP/1.1 200 OK\r\n"), std::string::npos) << response;
    EXPECT_NE(proxied_request.find("X-Normalized-Host: example.com\r\n"), std::string::npos) << proxied_request;
    EXPECT_NE(proxied_request.find("X-Raw-Host: Example.COM.:8080\r\n"), std::string::npos) << proxied_request;
}

TEST(LiteNginxRuntimeTest, WritesConnectionAndTlsMetadataInAccessLogAndRouteScript) {
    TestLoggingScope logging_scope;
    TestPemFile cert("tls-meta-cert", kSelfSignedCertPem);
    TestPemFile key("tls-meta-key", kSelfSignedKeyPem);
    TestLogFile access_file;
    TestScriptFile script("tls_meta_script",
                          "resp.sendJson(200, {"
                          "local_addr: $conn.local_addr, local_port: $conn.local_port, "
                          "remote_addr: $conn.remote_addr, id: $conn.id, requests: $conn.requests, "
                          "stream_id: $conn.stream_id, transport: $conn.transport, "
                          "scheme: $conn.scheme, tls: $conn.tls, "
                          "version: $tls.version, cipher: $tls.cipher, sni: $tls.sni, "
                          "alpn: $tls.alpn, resumed: $tls.session_resumed, early_data: $tls.early_data});");
    ASSERT_TRUE(cert.ok());
    ASSERT_TRUE(key.ok());
    ASSERT_TRUE(access_file.valid());
    ASSERT_TRUE(script.ok());

    const std::uint16_t port = reserve_loopback_port();
    ASSERT_NE(port, 0);

    std::string config_text = R"(
worker_processes 1;
logging {
    appender access_file {
        type file;
        path ACCESS_PATH;
        min_level info;
        max_level info;
    }
    logger lite_nginx.access {
        level info;
        appender access_file;
        additive off;
    }
    root_logger {
        level warn;
        appender access_file;
    }
}
http {
    listen 127.0.0.1:LISTEN_PORT ssl;
    access_log lite_nginx.access "local=${$conn.local_addr}:${$conn.local_port} remote=${$conn.remote_addr} conn_id=${$conn.id} conn_reqs=${$conn.requests} stream=${$conn.stream_id} transport=${$conn.transport} proto=${$conn.http_version} scheme=${$conn.scheme} tls=${$conn.tls} tls_ver=${$tls.version} tls_cipher=${$tls.cipher} tls_sni=${$tls.sni} tls_alpn=${$tls.alpn} tls_resumed=${$tls.session_resumed} tls_early=${$tls.early_data} status=${$access.status}";

    server {
        server_name localhost;
        certificate CERT_FILE;
        certificate_key KEY_FILE;
        location /* { script_file SCRIPT_PATH; }
    }
}
)";
    config_text.replace(config_text.find("ACCESS_PATH"), sizeof("ACCESS_PATH") - 1, access_file.path());
    config_text.replace(config_text.find("LISTEN_PORT"), sizeof("LISTEN_PORT") - 1, std::to_string(port));
    config_text.replace(config_text.find("CERT_FILE"), sizeof("CERT_FILE") - 1, cert.path());
    config_text.replace(config_text.find("KEY_FILE"), sizeof("KEY_FILE") - 1, key.path());
    config_text.replace(config_text.find("SCRIPT_PATH"), sizeof("SCRIPT_PATH") - 1, script.path());

    auto config = ConfigLoader::load_from_string(config_text, "tls_meta_runtime.conf");
    ASSERT_TRUE(config.has_value()) << config.error().message;
    auto log_config = fiber::lite_nginx::logging::LoggingBuilder::build(*config);
    ASSERT_TRUE(log_config.has_value()) << log_config.error().message;
    auto initialized = fiber::log::LoggerManager::global().initialize(std::move(*log_config));
    ASSERT_TRUE(initialized.has_value()) << initialized.error().message;
    auto runtime = RuntimeBuilder::build(*config);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().message;

    Http2GzipOutcome outcome;
    std::future_status client_status = std::future_status::timeout;
    {
        RuntimeHarness harness(*runtime);
        fiber::event::EventLoopGroup client_group(1);
        client_group.start();
        std::promise<Http2GzipOutcome> client_promise;
        auto client_future = client_promise.get_future();
        fiber::async::spawn(client_group.at(0), [&]() {
            return run_http2_gzip_client(&client_group.at(0), harness.port(), &client_promise);
        });

        client_status = client_future.wait_for(5s);
        if (client_status == std::future_status::ready) {
            outcome = client_future.get();
        }
        client_group.stop();
        client_group.join();
    }

    ASSERT_EQ(client_status, std::future_status::ready);
    EXPECT_EQ(outcome.error, fiber::common::IoErr::None);
    EXPECT_EQ(outcome.status_code, 200);
    EXPECT_NE(outcome.body.find("\"local_addr\":\"127.0.0.1\""), std::string::npos) << outcome.body;
    EXPECT_NE(outcome.body.find("\"local_port\":" + std::to_string(port)), std::string::npos) << outcome.body;
    EXPECT_NE(outcome.body.find("\"remote_addr\":\"127.0.0.1\""), std::string::npos) << outcome.body;
    EXPECT_NE(outcome.body.find("\"requests\":1"), std::string::npos) << outcome.body;
    EXPECT_NE(outcome.body.find("\"stream_id\":1"), std::string::npos) << outcome.body;
    EXPECT_NE(outcome.body.find("\"transport\":\"tls\""), std::string::npos) << outcome.body;
    EXPECT_NE(outcome.body.find("\"scheme\":\"https\""), std::string::npos) << outcome.body;
    EXPECT_NE(outcome.body.find("\"tls\":true"), std::string::npos) << outcome.body;
    EXPECT_NE(outcome.body.find("\"version\":\"TLSv1.3\""), std::string::npos) << outcome.body;
    EXPECT_NE(outcome.body.find("\"cipher\":\"TLS_"), std::string::npos) << outcome.body;
    EXPECT_NE(outcome.body.find("\"sni\":\"localhost\""), std::string::npos) << outcome.body;
    EXPECT_NE(outcome.body.find("\"alpn\":\"h2\""), std::string::npos) << outcome.body;
    EXPECT_NE(outcome.body.find("\"resumed\":false"), std::string::npos) << outcome.body;
    EXPECT_NE(outcome.body.find("\"early_data\":false"), std::string::npos) << outcome.body;

    const std::string access = access_file.read();
    EXPECT_NE(access.find("local=127.0.0.1:" + std::to_string(port)), std::string::npos) << access;
    EXPECT_NE(access.find("remote=127.0.0.1"), std::string::npos) << access;
    EXPECT_NE(access.find("conn_reqs=1"), std::string::npos) << access;
    EXPECT_NE(access.find("stream=1"), std::string::npos) << access;
    EXPECT_NE(access.find("transport=tls"), std::string::npos) << access;
    EXPECT_NE(access.find("proto=HTTP/2"), std::string::npos) << access;
    EXPECT_NE(access.find("scheme=https"), std::string::npos) << access;
    EXPECT_NE(access.find("tls=true"), std::string::npos) << access;
    EXPECT_NE(access.find("tls_ver=TLSv1.3"), std::string::npos) << access;
    EXPECT_NE(access.find("tls_cipher=TLS_"), std::string::npos) << access;
    EXPECT_NE(access.find("tls_sni=localhost"), std::string::npos) << access;
    EXPECT_NE(access.find("tls_alpn=h2"), std::string::npos) << access;
    EXPECT_NE(access.find("tls_resumed=false"), std::string::npos) << access;
    EXPECT_NE(access.find("tls_early=false"), std::string::npos) << access;
    EXPECT_NE(access.find("status=200"), std::string::npos) << access;
}

} // namespace
