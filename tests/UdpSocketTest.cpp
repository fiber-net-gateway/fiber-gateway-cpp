#include <gtest/gtest.h>

#include <array>
#include <cerrno>
#include <chrono>
#include <coroutine>
#include <cstring>
#include <future>
#include <netinet/udp.h>
#include <string_view>
#include <sys/socket.h>
#include <unistd.h>

#include <fiber/async/Sleep.h>
#include <fiber/async/Spawn.h>
#include <fiber/common/IoError.h>
#include <fiber/event/EventLoopGroup.h>
#include <fiber/net/SocketAddress.h>
#include <fiber/net/UdpSocket.h>

namespace {

using DetachedTask = fiber::async::DetachedTask;

struct PacketMetadataOutcome {
    fiber::common::IoErr err = fiber::common::IoErr::Unknown;
    fiber::net::SocketAddress peer{};
    fiber::net::SocketAddress local{};
    fiber::net::UdpEcn ecn = fiber::net::UdpEcn::Unspecified;
};

struct BatchReceiveOutcome {
    fiber::common::IoErr err = fiber::common::IoErr::Unknown;
    std::size_t count = 0;
    bool ordered_payloads = false;
};

struct GsoOutcome {
    fiber::common::IoErr err = fiber::common::IoErr::Unknown;
    bool supported = true;
    bool ordered_segments = false;
};

struct GroOutcome {
    fiber::common::IoErr err = fiber::common::IoErr::None;
    bool supported = true;
    bool payload_matched = false;
    std::size_t segments_received = 0;
};

struct BatchValidationOutcome {
    fiber::common::IoErr send_err = fiber::common::IoErr::Unknown;
    fiber::common::IoErr wait_err = fiber::common::IoErr::Unknown;
};

struct BatchPartialOutcome {
    fiber::common::IoErr err = fiber::common::IoErr::Unknown;
    std::size_t sent = 0;
    bool received_prefix = false;
};

struct ReadCallbackContext {
    fiber::net::UdpSocket *socket = nullptr;
    std::promise<fiber::common::IoErr> *done_promise = nullptr;
    bool completed = false;
};

void on_udp_read_ready(void *opaque, fiber::common::IoErr err) noexcept {
    auto *ctx = static_cast<ReadCallbackContext *>(opaque);
    if (ctx == nullptr || ctx->completed) {
        return;
    }
    if (err == fiber::common::IoErr::None) {
        std::array<char, 16> buf{};
        auto received = ctx->socket->try_recv_from(buf.data(), buf.size());
        if (!received && received.error() == fiber::common::IoErr::WouldBlock) {
            return;
        }
        err = received ? fiber::common::IoErr::None : received.error();
    }

    ctx->completed = true;
    (void) ctx->socket->clear_read_callback(&on_udp_read_ready, ctx);
    ctx->socket->close();
    ctx->done_promise->set_value(err);
}

fiber::common::IoResult<fiber::net::SocketAddress> get_bound_address(int fd) {
    sockaddr_storage bound{};
    socklen_t len = sizeof(bound);
    if (::getsockname(fd, reinterpret_cast<sockaddr *>(&bound), &len) != 0) {
        return std::unexpected(fiber::common::io_err_from_errno(errno));
    }
    fiber::net::SocketAddress out;
    if (!fiber::net::SocketAddress::from_sockaddr(reinterpret_cast<const sockaddr *>(&bound), len, out)) {
        return std::unexpected(fiber::common::IoErr::NotSupported);
    }
    return out;
}

DetachedTask server_echo(fiber::event::EventLoop *loop, std::promise<uint16_t> *port_promise,
                         std::promise<fiber::common::IoErr> *done_promise) {
    auto *server = new fiber::net::UdpSocket(*loop);
    fiber::net::UdpBindOptions options{};
    fiber::net::SocketAddress addr(fiber::net::IpAddress::loopback_v4(), 0);

    auto bind_result = server->bind(addr, options);
    if (!bind_result) {
        port_promise->set_value(0);
        done_promise->set_value(bind_result.error());
        delete server;
        co_return;
    }

    auto local_result = get_bound_address(server->fd());
    if (!local_result) {
        port_promise->set_value(0);
        done_promise->set_value(local_result.error());
        server->close();
        delete server;
        co_return;
    }
    port_promise->set_value(local_result->port());

    char buf[64] = {};
    auto recv_result = co_await server->recv_from(buf, sizeof(buf));
    if (!recv_result) {
        done_promise->set_value(recv_result.error());
        server->close();
        delete server;
        co_return;
    }

    constexpr std::string_view reply = "pong";
    auto send_result = co_await server->send_to(reply.data(), reply.size(), recv_result->peer);
    if (!send_result) {
        done_promise->set_value(send_result.error());
    } else {
        done_promise->set_value(fiber::common::IoErr::None);
    }
    server->close();
    delete server;
    co_return;
}

DetachedTask client_echo(fiber::event::EventLoop *loop, uint16_t port,
                         std::promise<fiber::common::IoErr> *done_promise) {
    auto *client = new fiber::net::UdpSocket(*loop);
    fiber::net::UdpBindOptions options{};
    fiber::net::SocketAddress local(fiber::net::IpAddress::loopback_v4(), 0);

    auto bind_result = client->bind(local, options);
    if (!bind_result) {
        done_promise->set_value(bind_result.error());
        delete client;
        co_return;
    }

    constexpr std::string_view message = "ping";
    fiber::net::SocketAddress server_addr(fiber::net::IpAddress::loopback_v4(), port);
    auto send_result = co_await client->send_to(message.data(), message.size(), server_addr);
    if (!send_result) {
        done_promise->set_value(send_result.error());
        client->close();
        delete client;
        co_return;
    }

    char buf[64] = {};
    auto recv_result = co_await client->recv_from(buf, sizeof(buf));
    if (!recv_result) {
        done_promise->set_value(recv_result.error());
        client->close();
        delete client;
        co_return;
    }

    std::string_view received(buf, recv_result->size);
    if (received != "pong") {
        done_promise->set_value(fiber::common::IoErr::Unknown);
    } else {
        done_promise->set_value(fiber::common::IoErr::None);
    }
    client->close();
    delete client;
    co_return;
}

#ifdef SO_REUSEPORT
DetachedTask bind_reuse_port(fiber::event::EventLoop *loop, std::promise<fiber::common::IoErr> *done_promise) {
    auto *first = new fiber::net::UdpSocket(*loop);
    auto *second = new fiber::net::UdpSocket(*loop);
    fiber::net::UdpBindOptions options{};
    options.reuse_port = true;

    fiber::net::SocketAddress addr(fiber::net::IpAddress::loopback_v4(), 0);
    auto bind_first = first->bind(addr, options);
    if (!bind_first) {
        done_promise->set_value(bind_first.error());
        delete first;
        delete second;
        co_return;
    }

    auto local_result = get_bound_address(first->fd());
    if (!local_result) {
        done_promise->set_value(local_result.error());
        first->close();
        delete first;
        delete second;
        co_return;
    }

    fiber::net::SocketAddress second_addr(fiber::net::IpAddress::loopback_v4(), local_result->port());
    auto bind_second = second->bind(second_addr, options);
    if (!bind_second) {
        done_promise->set_value(bind_second.error());
    } else {
        done_promise->set_value(fiber::common::IoErr::None);
    }

    first->close();
    second->close();
    delete first;
    delete second;
    co_return;
}
#endif

DetachedTask server_recv_packet(fiber::event::EventLoop *loop, std::promise<uint16_t> *port_promise,
                                std::promise<PacketMetadataOutcome> *done_promise) {
    auto *server = new fiber::net::UdpSocket(*loop);
    fiber::net::UdpBindOptions options{};
    options.recv_packet_info = true;
    options.recv_ecn = true;

    auto bind_result = server->bind(fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), 0), options);
    if (!bind_result) {
        port_promise->set_value(0);
        done_promise->set_value(PacketMetadataOutcome{.err = bind_result.error()});
        delete server;
        co_return;
    }

    port_promise->set_value(server->local_addr().port());

    std::array<char, 32> buf{};
    auto recv_result = co_await server->recv_packet(buf.data(), buf.size());
    PacketMetadataOutcome outcome;
    if (!recv_result) {
        outcome.err = recv_result.error();
    } else {
        outcome.err = fiber::common::IoErr::None;
        outcome.peer = recv_result->peer;
        outcome.local = recv_result->local;
        outcome.ecn = recv_result->ecn;
    }

    server->close();
    delete server;
    done_promise->set_value(outcome);
}

DetachedTask client_send_packet_with_ecn(fiber::event::EventLoop *loop, uint16_t port,
                                         std::promise<fiber::common::IoErr> *done_promise) {
    auto *client = new fiber::net::UdpSocket(*loop);
    auto bind_result = client->bind(fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), 0), {});
    if (!bind_result) {
        done_promise->set_value(bind_result.error());
        delete client;
        co_return;
    }

    constexpr std::string_view message = "ecn";
    fiber::net::UdpPacketSendSpec spec;
    spec.buf = message.data();
    spec.len = message.size();
    spec.peer = fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), port);
    spec.ecn = fiber::net::UdpEcn::Ect0;

    auto send_result = co_await client->send_packet(spec);
    done_promise->set_value(send_result ? fiber::common::IoErr::None : send_result.error());
    client->close();
    delete client;
}

DetachedTask server_recv_two_packets(fiber::event::EventLoop *loop, std::promise<uint16_t> *port_promise,
                                     std::promise<fiber::common::IoErr> *done_promise) {
    auto *server = new fiber::net::UdpSocket(*loop);
    auto bind_result = server->bind(fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), 0), {});
    if (!bind_result) {
        port_promise->set_value(0);
        done_promise->set_value(bind_result.error());
        delete server;
        co_return;
    }

    port_promise->set_value(server->local_addr().port());

    std::array<char, 32> buf{};
    for (int i = 0; i < 2; ++i) {
        auto recv_result = co_await server->recv_from(buf.data(), buf.size());
        if (!recv_result) {
            done_promise->set_value(recv_result.error());
            server->close();
            delete server;
            co_return;
        }
    }

    server->close();
    delete server;
    done_promise->set_value(fiber::common::IoErr::None);
}

DetachedTask client_batch_send_packets(fiber::event::EventLoop *loop, uint16_t port,
                                       std::promise<fiber::common::IoResult<size_t>> *done_promise) {
    auto *client = new fiber::net::UdpSocket(*loop);
    auto bind_result = client->bind(fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), 0), {});
    if (!bind_result) {
        done_promise->set_value(std::unexpected(bind_result.error()));
        delete client;
        co_return;
    }

    constexpr std::string_view first = "one";
    constexpr std::string_view second = "two";
    fiber::net::SocketAddress peer(fiber::net::IpAddress::loopback_v4(), port);
    fiber::net::UdpPacketSendSpec specs[2]{};
    specs[0].buf = first.data();
    specs[0].len = first.size();
    specs[0].peer = peer;
    specs[1].buf = second.data();
    specs[1].len = second.size();
    specs[1].peer = peer;

    done_promise->set_value(client->try_send_packets(specs, 2));
    client->close();
    delete client;
}

DetachedTask batch_receive_packets(fiber::event::EventLoop *loop, std::promise<BatchReceiveOutcome> *done_promise) {
    fiber::net::UdpSocket server(*loop);
    fiber::net::UdpSocket client(*loop);
    auto bound = server.bind(fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), 0), {});
    if (!bound) {
        done_promise->set_value(BatchReceiveOutcome{.err = bound.error()});
        co_return;
    }
    bound = client.bind(fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), 0), {});
    if (!bound) {
        done_promise->set_value(BatchReceiveOutcome{.err = bound.error()});
        server.close();
        co_return;
    }

    constexpr std::string_view first = "first";
    constexpr std::string_view second = "second";
    fiber::net::UdpPacketSendSpec specs[2]{};
    specs[0].buf = first.data();
    specs[0].len = first.size();
    specs[0].peer = server.local_addr();
    specs[1].buf = second.data();
    specs[1].len = second.size();
    specs[1].peer = server.local_addr();
    auto sent = client.try_send_packets(specs, 2);
    if (!sent || *sent != 2) {
        done_promise->set_value(BatchReceiveOutcome{.err = sent ? fiber::common::IoErr::Unknown : sent.error()});
        client.close();
        server.close();
        co_return;
    }

    auto readable = co_await server.wait_readable(std::chrono::seconds(2));
    if (!readable) {
        done_promise->set_value(BatchReceiveOutcome{.err = readable.error()});
        client.close();
        server.close();
        co_return;
    }

    std::array<char, 16> first_buf{};
    std::array<char, 16> second_buf{};
    fiber::net::UdpPacketRecvSlot slots[2]{};
    slots[0].buf = first_buf.data();
    slots[0].capacity = first_buf.size();
    slots[1].buf = second_buf.data();
    slots[1].capacity = second_buf.size();
    auto received = server.try_recv_packets(slots, 2);

    BatchReceiveOutcome outcome{};
    if (!received) {
        outcome.err = received.error();
    } else {
        outcome.err = fiber::common::IoErr::None;
        outcome.count = *received;
        outcome.ordered_payloads = *received == 2 &&
                                   std::string_view(first_buf.data(), slots[0].result.size) == first &&
                                   std::string_view(second_buf.data(), slots[1].result.size) == second;
    }
    client.close();
    server.close();
    done_promise->set_value(outcome);
}

DetachedTask gso_send_segments(fiber::event::EventLoop *loop, std::promise<GsoOutcome> *done_promise) {
    fiber::net::UdpSocket server(*loop);
    fiber::net::UdpSocket client(*loop);
    auto bound = server.bind(fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), 0), {});
    if (!bound) {
        done_promise->set_value(GsoOutcome{.err = bound.error()});
        co_return;
    }
    bound = client.bind(fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), 0), {});
    if (!bound) {
        done_promise->set_value(GsoOutcome{.err = bound.error()});
        server.close();
        co_return;
    }

    // A pre-4.18 kernel ignores the UDP_SEGMENT cmsg and delivers one unsegmented
    // datagram instead of failing, so ask the kernel before sending.
    int gso_size = 0;
    socklen_t gso_size_len = sizeof(gso_size);
    if (::getsockopt(client.fd(), SOL_UDP, UDP_SEGMENT, &gso_size, &gso_size_len) != 0) {
        done_promise->set_value(GsoOutcome{.err = fiber::common::IoErr::None, .supported = false});
        client.close();
        server.close();
        co_return;
    }

    constexpr std::array<char, 9> payload{'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i'};
    fiber::net::UdpPacketSendSpec spec{};
    spec.buf = payload.data();
    spec.len = payload.size();
    spec.peer = server.local_addr();
    spec.gso_segment_size = 3;
    auto sent = client.try_send_packet(spec);
    if (!sent) {
        const bool unsupported =
                sent.error() == fiber::common::IoErr::NotSupported || sent.error() == fiber::common::IoErr::Invalid;
        done_promise->set_value(
                GsoOutcome{.err = unsupported ? fiber::common::IoErr::None : sent.error(), .supported = !unsupported});
        client.close();
        server.close();
        co_return;
    }

    GsoOutcome outcome{.err = fiber::common::IoErr::None};
    constexpr std::string_view expected[3] = {"abc", "def", "ghi"};
    outcome.ordered_segments = true;
    for (auto i: expected) {
        std::array<char, 8> buf{};
        auto received = co_await server.recv_from(buf.data(), buf.size(), std::chrono::seconds(2));
        if (!received) {
            outcome.err = received.error();
            outcome.ordered_segments = false;
            break;
        }
        outcome.ordered_segments = outcome.ordered_segments && std::string_view(buf.data(), received->size) == i;
    }
    client.close();
    server.close();
    done_promise->set_value(outcome);
}

DetachedTask gro_recv_gso_train(fiber::event::EventLoop *loop, std::promise<GroOutcome> *done_promise) {
    fiber::net::UdpSocket server(*loop);
    fiber::net::UdpSocket client(*loop);
    fiber::net::UdpBindOptions server_opts{};
    server_opts.recv_packet_info = true;
    server_opts.recv_ecn = true;
    auto bound = server.bind(fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), 0), server_opts);
    if (!bound) {
        done_promise->set_value(GroOutcome{.err = bound.error()});
        co_return;
    }
    auto gro_ok = server.set_recv_gro(true);
    if (!gro_ok) {
        server.close();
        const bool unsupported =
                gro_ok.error() == fiber::common::IoErr::NotSupported || gro_ok.error() == fiber::common::IoErr::Invalid;
        done_promise->set_value(GroOutcome{.err = unsupported ? fiber::common::IoErr::None : gro_ok.error(),
                                           .supported = !unsupported});
        co_return;
    }

    bound = client.bind(fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), 0), {});
    if (!bound) {
        server.close();
        done_promise->set_value(GroOutcome{.err = bound.error()});
        co_return;
    }

    constexpr std::uint16_t kSegSize = 1200;
    constexpr std::size_t kSegCount = 3;
    std::array<std::uint8_t, kSegSize * kSegCount> send_buf{};
    for (std::size_t seg = 0; seg < kSegCount; ++seg) {
        std::memset(send_buf.data() + (seg * kSegSize), static_cast<int>(0x41 + seg), kSegSize);
    }

    fiber::net::UdpPacketSendSpec spec{};
    spec.buf = send_buf.data();
    spec.len = send_buf.size();
    spec.peer = server.local_addr();
    spec.gso_segment_size = kSegSize;
    auto sent = client.try_send_packet(spec);
    if (!sent) {
        for (std::size_t seg = 0; seg < kSegCount; ++seg) {
            auto one = co_await client.send_to(send_buf.data() + (seg * kSegSize), kSegSize, server.local_addr());
            if (!one) {
                client.close();
                server.close();
                done_promise->set_value(GroOutcome{.err = one.error()});
                co_return;
            }
        }
    }

    GroOutcome outcome{};
    std::array<std::uint8_t, 65536> recv_buf{};
    std::array<std::uint8_t, kSegSize * kSegCount> assembled{};
    std::size_t assembled_len = 0;
    while (assembled_len < send_buf.size()) {
        auto received = co_await server.recv_packet(recv_buf.data(), recv_buf.size(), std::chrono::seconds(2));
        if (!received) {
            outcome.err = received.error();
            break;
        }
        if (received->truncated || assembled_len + received->size > assembled.size()) {
            outcome.err = fiber::common::IoErr::MessageTooLarge;
            break;
        }
        std::memcpy(assembled.data() + assembled_len, recv_buf.data(), received->size);
        assembled_len += received->size;
        if (received->gro_segment_size > 0 && received->gro_segment_size < received->size) {
            outcome.segments_received += (received->size + received->gro_segment_size - 1) / received->gro_segment_size;
        } else {
            ++outcome.segments_received;
        }
    }
    outcome.payload_matched =
            assembled_len == send_buf.size() && std::memcmp(assembled.data(), send_buf.data(), send_buf.size()) == 0;
    client.close();
    server.close();
    done_promise->set_value(outcome);
}

DetachedTask reject_invalid_send_batch_before_syscall(fiber::event::EventLoop *loop,
                                                      std::promise<BatchValidationOutcome> *done_promise) {
    fiber::net::UdpSocket server(*loop);
    fiber::net::UdpSocket client(*loop);
    auto bound = server.bind(fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), 0), {});
    if (!bound) {
        done_promise->set_value(BatchValidationOutcome{.send_err = bound.error()});
        co_return;
    }
    bound = client.bind(fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), 0), {});
    if (!bound) {
        done_promise->set_value(BatchValidationOutcome{.send_err = bound.error()});
        server.close();
        co_return;
    }

    constexpr std::string_view payload = "valid-prefix";
    fiber::net::UdpPacketSendSpec specs[2]{};
    specs[0].buf = payload.data();
    specs[0].len = payload.size();
    specs[0].peer = server.local_addr();
    specs[1].buf = nullptr;
    specs[1].len = 1;
    specs[1].peer = server.local_addr();

    auto sent = client.try_send_packets(specs, 2);
    BatchValidationOutcome outcome{};
    outcome.send_err = sent ? fiber::common::IoErr::None : sent.error();
    auto readable = co_await server.wait_readable(std::chrono::milliseconds(50));
    outcome.wait_err = readable ? fiber::common::IoErr::None : readable.error();
    client.close();
    server.close();
    done_promise->set_value(outcome);
}

DetachedTask send_batch_with_kernel_partial_prefix(fiber::event::EventLoop *loop,
                                                   std::promise<BatchPartialOutcome> *done_promise) {
    fiber::net::UdpSocket server(*loop);
    fiber::net::UdpSocket client(*loop);
    auto bound = server.bind(fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), 0), {});
    if (!bound) {
        done_promise->set_value(BatchPartialOutcome{.err = bound.error()});
        co_return;
    }
    bound = client.bind(fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), 0), {});
    if (!bound) {
        done_promise->set_value(BatchPartialOutcome{.err = bound.error()});
        server.close();
        co_return;
    }

    constexpr std::string_view first = "prefix";
    constexpr std::string_view second = "unsupported-family";
    fiber::net::UdpPacketSendSpec specs[2]{};
    specs[0].buf = first.data();
    specs[0].len = first.size();
    specs[0].peer = server.local_addr();
    specs[1].buf = second.data();
    specs[1].len = second.size();
    specs[1].peer = fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v6(), server.local_addr().port());

    auto sent = client.try_send_packets(specs, 2);
    BatchPartialOutcome outcome{};
    if (!sent) {
        outcome.err = sent.error();
    } else {
        outcome.err = fiber::common::IoErr::None;
        outcome.sent = *sent;
        std::array<char, 16> buf{};
        auto received = co_await server.recv_from(buf.data(), buf.size(), std::chrono::seconds(1));
        outcome.received_prefix = received && std::string_view(buf.data(), received->size) == first;
    }
    client.close();
    server.close();
    done_promise->set_value(outcome);
}

DetachedTask server_wait_readable_then_recv(fiber::event::EventLoop *loop, std::promise<uint16_t> *port_promise,
                                            std::promise<fiber::common::IoErr> *done_promise) {
    auto *server = new fiber::net::UdpSocket(*loop);
    auto bind_result = server->bind(fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), 0), {});
    if (!bind_result) {
        port_promise->set_value(0);
        done_promise->set_value(bind_result.error());
        delete server;
        co_return;
    }

    port_promise->set_value(server->local_addr().port());

    auto wait_result = co_await server->wait_readable(std::chrono::seconds(2));
    if (!wait_result) {
        done_promise->set_value(wait_result.error());
        server->close();
        delete server;
        co_return;
    }
    std::array<char, 16> buf{};
    auto recv_result = co_await server->recv_from(buf.data(), buf.size());
    done_promise->set_value(recv_result ? fiber::common::IoErr::None : recv_result.error());
    server->close();
    delete server;
}

DetachedTask client_sleep_then_send(fiber::event::EventLoop *loop, uint16_t port,
                                    std::promise<fiber::common::IoErr> *done_promise) {
    auto *client = new fiber::net::UdpSocket(*loop);
    auto bind_result = client->bind(fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), 0), {});
    if (!bind_result) {
        done_promise->set_value(bind_result.error());
        delete client;
        co_return;
    }

    co_await fiber::async::sleep(std::chrono::milliseconds(20));

    constexpr std::string_view message = "wake";
    auto send_result = co_await client->send_to(message.data(), message.size(),
                                                fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), port));
    done_promise->set_value(send_result ? fiber::common::IoErr::None : send_result.error());
    client->close();
    delete client;
}

struct SingleBatchFastPathOutcome {
    fiber::common::IoErr err = fiber::common::IoErr::Unknown;
    bool payload_matched = false;
    bool drained_to_would_block = false;
    bool blocked_after_drain = false;
};

DetachedTask single_packet_batch_fast_path(fiber::event::EventLoop *loop,
                                           std::promise<SingleBatchFastPathOutcome> *done_promise) {
    fiber::net::UdpSocket server(*loop);
    fiber::net::UdpSocket client(*loop);
    auto bound = server.bind(fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), 0), {});
    if (!bound) {
        done_promise->set_value(SingleBatchFastPathOutcome{.err = bound.error()});
        co_return;
    }
    bound = client.bind(fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), 0), {});
    if (!bound) {
        done_promise->set_value(SingleBatchFastPathOutcome{.err = bound.error()});
        server.close();
        co_return;
    }

    constexpr std::string_view payload = "single-fast-path";
    fiber::net::UdpPacketSendSpec spec{};
    spec.buf = payload.data();
    spec.len = payload.size();
    spec.peer = server.local_addr();
    auto sent = client.try_send_packets(&spec, 1);
    if (!sent || *sent != 1) {
        done_promise->set_value(SingleBatchFastPathOutcome{.err = sent ? fiber::common::IoErr::Unknown : sent.error()});
        client.close();
        server.close();
        co_return;
    }

    auto readable = co_await server.wait_readable(std::chrono::seconds(2));
    if (!readable) {
        done_promise->set_value(SingleBatchFastPathOutcome{.err = readable.error()});
        client.close();
        server.close();
        co_return;
    }

    std::array<char, 32> buf{};
    fiber::net::UdpPacketRecvSlot slot{};
    slot.buf = buf.data();
    slot.capacity = buf.size();
    auto received = server.try_recv_packets(&slot, 1);
    SingleBatchFastPathOutcome outcome{};
    if (!received || *received != 1) {
        outcome.err = received ? fiber::common::IoErr::Unknown : received.error();
    } else {
        outcome.err = fiber::common::IoErr::None;
        outcome.payload_matched = std::string_view(buf.data(), slot.result.size) == payload &&
                                  slot.result.peer.ip() == client.local_addr().ip() &&
                                  slot.result.peer.port() == client.local_addr().port();
        auto probe = server.try_recv_packets(&slot, 1);
        outcome.drained_to_would_block = !probe && probe.error() == fiber::common::IoErr::WouldBlock;
        outcome.blocked_after_drain = !server.read_ready();
    }
    client.close();
    server.close();
    done_promise->set_value(outcome);
}

DetachedTask wait_writable_succeeds(fiber::event::EventLoop *loop,
                                    std::promise<fiber::common::IoResult<void>> *done_promise) {
    auto *socket = new fiber::net::UdpSocket(*loop);
    auto bind_result = socket->bind(fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), 0), {});
    if (!bind_result) {
        done_promise->set_value(std::unexpected(bind_result.error()));
        delete socket;
        co_return;
    }

    auto result = co_await socket->wait_writable(std::chrono::seconds(1));
    socket->close();
    delete socket;
    done_promise->set_value(result);
}

DetachedTask register_udp_read_callback(fiber::net::UdpSocket *socket, ReadCallbackContext *ctx,
                                        std::promise<fiber::common::IoErr> *registered_promise) {
    const fiber::common::IoErr err = socket->set_read_callback(&on_udp_read_ready, ctx);
    registered_promise->set_value(err);
    if (err != fiber::common::IoErr::None) {
        ctx->completed = true;
        socket->close();
        ctx->done_promise->set_value(err);
    }
    co_return;
}

} // namespace

TEST(UdpSocketTest, RecvFromSendToRoundTrip) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    std::promise<uint16_t> port_promise;
    std::promise<fiber::common::IoErr> server_promise;
    std::promise<fiber::common::IoErr> client_promise;
    auto port_future = port_promise.get_future();
    auto server_future = server_promise.get_future();
    auto client_future = client_promise.get_future();

    fiber::async::spawn(group.at(0), [&]() { return server_echo(&group.at(0), &port_promise, &server_promise); });

    uint16_t port = port_future.get();
    if (port == 0) {
        group.stop();
        group.join();
        FAIL() << "bind did not produce a valid port";
        return;
    }

    fiber::async::spawn(group.at(0), [&]() { return client_echo(&group.at(0), port, &client_promise); });

    if (server_future.wait_for(std::chrono::seconds(2)) != std::future_status::ready) {
        group.stop();
        group.join();
        FAIL() << "server did not complete in time";
        return;
    }
    if (client_future.wait_for(std::chrono::seconds(2)) != std::future_status::ready) {
        group.stop();
        group.join();
        FAIL() << "client did not complete in time";
        return;
    }

    EXPECT_EQ(server_future.get(), fiber::common::IoErr::None);
    EXPECT_EQ(client_future.get(), fiber::common::IoErr::None);

    group.stop();
    group.join();
}

#ifdef SO_REUSEPORT
TEST(UdpSocketTest, ReusePortAllowsSecondBind) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    std::promise<fiber::common::IoErr> result_promise;
    auto result_future = result_promise.get_future();

    fiber::async::spawn(group.at(0), [&]() { return bind_reuse_port(&group.at(0), &result_promise); });

    if (result_future.wait_for(std::chrono::seconds(2)) != std::future_status::ready) {
        group.stop();
        group.join();
        FAIL() << "reuse_port bind did not complete in time";
        return;
    }

    fiber::common::IoErr result = result_future.get();
    if (result == fiber::common::IoErr::NotSupported) {
        group.stop();
        group.join();
        GTEST_SKIP() << "SO_REUSEPORT not supported";
    }

    EXPECT_EQ(result, fiber::common::IoErr::None);
    group.stop();
    group.join();
}
#endif

TEST(UdpSocketTest, RecvPacketReportsLocalAddressAndEcn) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    std::promise<uint16_t> port_promise;
    std::promise<PacketMetadataOutcome> server_promise;
    std::promise<fiber::common::IoErr> client_promise;
    auto port_future = port_promise.get_future();
    auto server_future = server_promise.get_future();
    auto client_future = client_promise.get_future();

    fiber::async::spawn(group.at(0),
                        [&]() { return server_recv_packet(&group.at(0), &port_promise, &server_promise); });

    uint16_t port = port_future.get();
    ASSERT_NE(port, 0);

    fiber::async::spawn(group.at(0),
                        [&]() { return client_send_packet_with_ecn(&group.at(0), port, &client_promise); });

    ASSERT_EQ(server_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    ASSERT_EQ(client_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);

    PacketMetadataOutcome server_result = server_future.get();
    EXPECT_EQ(client_future.get(), fiber::common::IoErr::None);
    EXPECT_EQ(server_result.err, fiber::common::IoErr::None);
    EXPECT_EQ(server_result.local.port(), port);
    EXPECT_EQ(server_result.local.to_string(),
              fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), port).to_string());
    EXPECT_EQ(server_result.ecn, fiber::net::UdpEcn::Ect0);

    group.stop();
    group.join();
}

DetachedTask server_recv_packet_v4(fiber::event::EventLoop *loop, std::promise<uint16_t> *port_promise,
                                   std::promise<PacketMetadataOutcome> *done_promise) {
    auto *server = new fiber::net::UdpSocket(*loop);
    fiber::net::UdpBindOptions options{};
    options.recv_packet_info = true;
    options.recv_ecn = true;

    auto bind_result = server->bind(fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), 0), options);
    if (!bind_result) {
        port_promise->set_value(0);
        done_promise->set_value(PacketMetadataOutcome{.err = bind_result.error()});
        delete server;
        co_return;
    }

    port_promise->set_value(server->local_addr().port());

    std::array<char, 32> buf{};
    auto recv_result = co_await server->recv_packet(buf.data(), buf.size());
    PacketMetadataOutcome outcome;
    if (!recv_result) {
        outcome.err = recv_result.error();
    } else {
        outcome.err = fiber::common::IoErr::None;
        outcome.peer = recv_result->peer;
        outcome.local = recv_result->local;
        outcome.ecn = recv_result->ecn;
    }

    server->close();
    delete server;
    done_promise->set_value(outcome);
}

DetachedTask client_send_v4_mapped_packet_with_ecn(fiber::event::EventLoop *loop, uint16_t port,
                                                   std::promise<fiber::common::IoErr> *done_promise) {
    // Dual-stack AF_INET6 sender addressing an IPv4 peer in v4-mapped form,
    // with the v4-mapped local a dual-stack listener learns from a received
    // IPv4 packet -- the address shape of every server-to-IPv4-client reply.
    auto *client = new fiber::net::UdpSocket(*loop);
    auto bind_result = client->bind(fiber::net::SocketAddress(fiber::net::IpAddress::any_v6(), 0), {});
    if (!bind_result) {
        done_promise->set_value(bind_result.error());
        delete client;
        co_return;
    }

    fiber::net::IpAddress mapped_peer;
    if (!fiber::net::IpAddress::parse("::ffff:127.0.0.1", mapped_peer)) {
        done_promise->set_value(fiber::common::IoErr::Invalid);
        client->close();
        delete client;
        co_return;
    }

    constexpr std::string_view message = "ecn-v4-mapped";
    fiber::net::UdpPacketSendSpec spec;
    spec.buf = message.data();
    spec.len = message.size();
    spec.peer = fiber::net::SocketAddress(mapped_peer, port);
    spec.local = fiber::net::SocketAddress(mapped_peer, port);
    spec.has_local = true;
    spec.ecn = fiber::net::UdpEcn::Ect0;

    auto send_result = co_await client->send_packet(spec);
    done_promise->set_value(send_result ? fiber::common::IoErr::None : send_result.error());
    client->close();
    delete client;
}

TEST(UdpSocketTest, DualStackSendToV4MappedPeerMarksEcn) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    std::promise<uint16_t> port_promise;
    std::promise<PacketMetadataOutcome> server_promise;
    std::promise<fiber::common::IoErr> client_promise;
    auto port_future = port_promise.get_future();
    auto server_future = server_promise.get_future();
    auto client_future = client_promise.get_future();

    fiber::async::spawn(group.at(0),
                        [&]() { return server_recv_packet_v4(&group.at(0), &port_promise, &server_promise); });

    uint16_t port = port_future.get();
    ASSERT_NE(port, 0);

    fiber::async::spawn(group.at(0),
                        [&]() { return client_send_v4_mapped_packet_with_ecn(&group.at(0), port, &client_promise); });

    ASSERT_EQ(server_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    ASSERT_EQ(client_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);

    PacketMetadataOutcome server_result = server_future.get();
    EXPECT_EQ(client_future.get(), fiber::common::IoErr::None);
    EXPECT_EQ(server_result.err, fiber::common::IoErr::None);
    // The kernel hands a v4-mapped destination to the IPv4 send path, which
    // parses only SOL_IP control messages: cmsg forms keyed by the sockaddr
    // family (IPV6_PKTINFO/IPV6_TCLASS) would silently drop both the source
    // address and the ECT marking.
    EXPECT_EQ(server_result.ecn, fiber::net::UdpEcn::Ect0);
    EXPECT_EQ(server_result.peer.ip(), fiber::net::IpAddress::loopback_v4());
    EXPECT_EQ(server_result.local.ip(), fiber::net::IpAddress::loopback_v4());

    group.stop();
    group.join();
}

TEST(UdpSocketTest, TrySendPacketsSendsWholeBatch) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    std::promise<uint16_t> port_promise;
    std::promise<fiber::common::IoErr> server_promise;
    std::promise<fiber::common::IoResult<size_t>> client_promise;
    auto port_future = port_promise.get_future();
    auto server_future = server_promise.get_future();
    auto client_future = client_promise.get_future();

    fiber::async::spawn(group.at(0),
                        [&]() { return server_recv_two_packets(&group.at(0), &port_promise, &server_promise); });

    uint16_t port = port_future.get();
    ASSERT_NE(port, 0);

    fiber::async::spawn(group.at(0), [&]() { return client_batch_send_packets(&group.at(0), port, &client_promise); });

    ASSERT_EQ(server_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    ASSERT_EQ(client_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);

    auto client_result = client_future.get();
    ASSERT_TRUE(client_result.has_value()) << static_cast<int>(client_result.error());
    EXPECT_EQ(*client_result, 2U);
    EXPECT_EQ(server_future.get(), fiber::common::IoErr::None);

    group.stop();
    group.join();
}

TEST(UdpSocketTest, TryRecvPacketsReceivesWholeBatchWithPerPacketResults) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    std::promise<BatchReceiveOutcome> promise;
    auto future = promise.get_future();
    fiber::async::spawn(group.at(0), [&]() { return batch_receive_packets(&group.at(0), &promise); });

    ASSERT_EQ(future.wait_for(std::chrono::seconds(3)), std::future_status::ready);
    const BatchReceiveOutcome outcome = future.get();
    EXPECT_EQ(outcome.err, fiber::common::IoErr::None);
    EXPECT_EQ(outcome.count, 2U);
    EXPECT_TRUE(outcome.ordered_payloads);

    group.stop();
    group.join();
}

TEST(UdpSocketTest, UdpGsoSplitsOneMessageIntoDatagrams) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    std::promise<GsoOutcome> promise;
    auto future = promise.get_future();
    fiber::async::spawn(group.at(0), [&]() { return gso_send_segments(&group.at(0), &promise); });

    ASSERT_EQ(future.wait_for(std::chrono::seconds(3)), std::future_status::ready);
    const GsoOutcome outcome = future.get();
    group.stop();
    group.join();
    if (!outcome.supported) {
        GTEST_SKIP() << "UDP_SEGMENT is not supported by this kernel";
    }
    EXPECT_EQ(outcome.err, fiber::common::IoErr::None);
    EXPECT_TRUE(outcome.ordered_segments);
}

TEST(UdpSocketTest, UdpGroReceivesMultiSegmentTrain) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    std::promise<GroOutcome> promise;
    auto future = promise.get_future();
    fiber::async::spawn(group.at(0), [&]() { return gro_recv_gso_train(&group.at(0), &promise); });

    ASSERT_EQ(future.wait_for(std::chrono::seconds(3)), std::future_status::ready);
    const GroOutcome outcome = future.get();
    group.stop();
    group.join();
    if (!outcome.supported) {
        GTEST_SKIP() << "UDP_GRO is not supported by this kernel";
    }
    EXPECT_EQ(outcome.err, fiber::common::IoErr::None);
    EXPECT_TRUE(outcome.payload_matched);
    EXPECT_EQ(outcome.segments_received, 3U);
}

TEST(UdpSocketTest, TrySendPacketsValidatesWholeBatchBeforeSending) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    std::promise<BatchValidationOutcome> promise;
    auto future = promise.get_future();
    fiber::async::spawn(group.at(0),
                        [&]() { return reject_invalid_send_batch_before_syscall(&group.at(0), &promise); });

    ASSERT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    const BatchValidationOutcome outcome = future.get();
    group.stop();
    group.join();
    EXPECT_EQ(outcome.send_err, fiber::common::IoErr::Invalid);
    EXPECT_EQ(outcome.wait_err, fiber::common::IoErr::TimedOut);
}

TEST(UdpSocketTest, TrySendPacketsReportsKernelSentPrefix) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    std::promise<BatchPartialOutcome> promise;
    auto future = promise.get_future();
    fiber::async::spawn(group.at(0), [&]() { return send_batch_with_kernel_partial_prefix(&group.at(0), &promise); });

    ASSERT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    const BatchPartialOutcome outcome = future.get();
    group.stop();
    group.join();
    EXPECT_EQ(outcome.err, fiber::common::IoErr::None);
    EXPECT_EQ(outcome.sent, 1U);
    EXPECT_TRUE(outcome.received_prefix);
}

TEST(UdpSocketTest, WaitReadableWakesOnIncomingPacket) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    std::promise<uint16_t> port_promise;
    std::promise<fiber::common::IoErr> server_promise;
    std::promise<fiber::common::IoErr> client_promise;
    auto port_future = port_promise.get_future();
    auto server_future = server_promise.get_future();
    auto client_future = client_promise.get_future();

    fiber::async::spawn(group.at(0),
                        [&]() { return server_wait_readable_then_recv(&group.at(0), &port_promise, &server_promise); });

    uint16_t port = port_future.get();
    ASSERT_NE(port, 0);

    fiber::async::spawn(group.at(0), [&]() { return client_sleep_then_send(&group.at(0), port, &client_promise); });

    ASSERT_EQ(server_future.wait_for(std::chrono::seconds(3)), std::future_status::ready);
    ASSERT_EQ(client_future.wait_for(std::chrono::seconds(3)), std::future_status::ready);

    EXPECT_EQ(server_future.get(), fiber::common::IoErr::None);
    EXPECT_EQ(client_future.get(), fiber::common::IoErr::None);

    group.stop();
    group.join();
}

TEST(UdpSocketTest, ReadCallbackWakesOnIncomingPacket) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::net::UdpSocket server(group.at(0));
    ASSERT_TRUE(server.bind(fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), 0), {}));

    std::promise<fiber::common::IoErr> registered_promise;
    std::promise<fiber::common::IoErr> callback_promise;
    std::promise<fiber::common::IoErr> client_promise;
    auto registered_future = registered_promise.get_future();
    auto callback_future = callback_promise.get_future();
    auto client_future = client_promise.get_future();
    ReadCallbackContext ctx{.socket = &server, .done_promise = &callback_promise};

    fiber::async::spawn(group.at(0), [&]() { return register_udp_read_callback(&server, &ctx, &registered_promise); });
    ASSERT_EQ(registered_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    ASSERT_EQ(registered_future.get(), fiber::common::IoErr::None);

    fiber::async::spawn(group.at(0), [&]() {
        return client_sleep_then_send(&group.at(0), server.local_addr().port(), &client_promise);
    });

    ASSERT_EQ(callback_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    ASSERT_EQ(client_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    EXPECT_EQ(callback_future.get(), fiber::common::IoErr::None);
    EXPECT_EQ(client_future.get(), fiber::common::IoErr::None);

    group.stop();
    group.join();
}

TEST(UdpSocketTest, WaitWritableSucceeds) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    std::promise<fiber::common::IoResult<void>> result_promise;
    auto result_future = result_promise.get_future();

    fiber::async::spawn(group.at(0), [&]() { return wait_writable_succeeds(&group.at(0), &result_promise); });

    ASSERT_EQ(result_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    auto result = result_future.get();
    ASSERT_TRUE(result.has_value()) << static_cast<int>(result.error());

    group.stop();
    group.join();
}

TEST(UdpSocketTest, SinglePacketBatchFastPathMatchesBatchSemantics) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    std::promise<SingleBatchFastPathOutcome> promise;
    auto future = promise.get_future();
    fiber::async::spawn(group.at(0), [&]() { return single_packet_batch_fast_path(&group.at(0), &promise); });

    ASSERT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    const SingleBatchFastPathOutcome outcome = future.get();
    group.stop();
    group.join();

    EXPECT_EQ(outcome.err, fiber::common::IoErr::None);
    EXPECT_TRUE(outcome.payload_matched);
    EXPECT_TRUE(outcome.drained_to_would_block);
    EXPECT_TRUE(outcome.blocked_after_drain);
}
