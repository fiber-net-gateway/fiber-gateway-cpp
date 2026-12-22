#include <gtest/gtest.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <future>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <utility>
#include <vector>

#include <fiber/async/Spawn.h>
#include <fiber/async/Task.h>
#include <fiber/common/IoError.h>
#include <fiber/common/mem/BufPool.h>
#include <fiber/common/mem/IoBuf.h>
#include <fiber/common/mem/IoBufChain.h>
#include <fiber/event/EventLoopGroup.h>
#include <fiber/http/ClientHttp1Exchange.h>
#include <fiber/http/ClientHttp1Types.h>
#include <fiber/http/Http1ClientConnection.h>
#include <fiber/http/HttpBodySpec.h>
#include <fiber/http/HttpCommon.h>
#include <fiber/http/HttpExchange.h>
#include <fiber/http/HttpHeaders.h>
#include <fiber/http/Server.h>
#include <fiber/http/endpoint/Http2Endpoint.h>
#include <fiber/net/IpAddress.h>
#include <fiber/net/SocketAddress.h>

#include <fiber/common/json/JsonEncode.h>
#include <fiber/common/util/RoutePathMatcher.h>
#include <fiber/http_script/ExchangeConstExtension.h>
#include <fiber/http_script/HttpScriptLib.h>
#include <fiber/http_script/HttpScriptServices.h>
#include <fiber/http_script/RouteScriptExtension.h>
#include <fiber/http_script/ScriptExchangeCtx.h>
#include <fiber/script/JsGc.h>
#include <fiber/script/JsValue.h>
#include <fiber/script/Script.h>
#include <fiber/script/ScriptCompiler.h>
#include <fiber/script/ScriptResult.h>
#include <fiber/script/json/JsValueEncode.h>
#include <fiber/script/std/NodeText.h>
#include <fiber/script/std/StdLibrary.h>

namespace {

using fiber::async::DetachedTask;
using fiber::async::Task;

fiber::common::IoResult<std::uint16_t> resolve_port(int fd) {
    sockaddr_storage bound{};
    socklen_t len = sizeof(bound);
    if (::getsockname(fd, reinterpret_cast<sockaddr *>(&bound), &len) != 0) {
        return std::unexpected(fiber::common::io_err_from_errno(errno));
    }
    fiber::net::SocketAddress local;
    if (!fiber::net::SocketAddress::from_sockaddr(reinterpret_cast<sockaddr *>(&bound), len, local)) {
        return std::unexpected(fiber::common::IoErr::NotSupported);
    }
    return local.port();
}

std::string chain_to_string(fiber::mem::IoBufChain chain) {
    std::string out;
    while (auto *front = chain.front()) {
        if (front->readable() == 0) {
            chain.drop_empty_front();
            continue;
        }
        out.append(reinterpret_cast<const char *>(front->readable_data()), front->readable());
        chain.consume_and_compact(front->readable());
    }
    return out;
}

Task<fiber::common::IoResult<std::string>> read_body_to_string(fiber::http::ClientHttp1Exchange &exchange) {
    std::string out;
    for (;;) {
        auto chunk_result = co_await exchange.read_body(64);
        if (!chunk_result) {
            co_return std::unexpected(chunk_result.error());
        }
        const bool last = chunk_result->complete();
        out.append(chain_to_string(std::move(*chunk_result)));
        if (last) {
            break;
        }
    }
    co_return out;
}

DetachedTask start_http_server(fiber::event::EventLoop *loop, fiber::http::HttpHandler handler,
                               std::promise<std::uint16_t> *port_promise,
                               std::promise<fiber::http::Server *> *server_promise) {
    auto *server = new fiber::http::Server(*loop, std::move(handler), nullptr);
    fiber::http::Http2Endpoint::Options options{};
    fiber::net::ListenOptions listen_options{};
    fiber::net::SocketAddress addr(fiber::net::IpAddress::loopback_v4(), 0);
    options.address = addr;
    options.listen = listen_options;
    auto *endpoint = server->add_endpoint<fiber::http::Http2Endpoint>(std::move(options));
    auto bind_result = server->start();
    if (!bind_result) {
        delete server;
        port_promise->set_value(0);
        server_promise->set_value(nullptr);
        co_return;
    }
    auto port_result = resolve_port(endpoint->listener_fd());
    port_promise->set_value(port_result ? *port_result : 0);
    server_promise->set_value(server);
    fiber::async::spawn(*loop, [server]() -> DetachedTask { co_await server->serve(); });
    co_return;
}

DetachedTask close_server_on_loop(fiber::http::Server *server, std::promise<void> *done_promise) {
    if (server) {
        co_await server->stop_and_wait();
    }
    done_promise->set_value();
    co_return;
}

// Compiles a script source against a fresh StdLibrary with the HTTP functions registered.
std::shared_ptr<fiber::script::Script> compile_http_script(std::string_view source) {
    auto lib = std::make_shared<fiber::script::std_lib::StdLibrary>();
    fiber::http_script::register_http_functions_to_lib(*lib);
    auto compiled = fiber::script::compile_script(*lib, source);
    EXPECT_TRUE(compiled.has_value()) << (compiled ? "" : compiled.error().message);
    if (!compiled) {
        return nullptr;
    }
    // The compiled Script bakes in function pointers; lib is only needed at compile time,
    // so keep it alive alongside the script for safety.
    return std::make_shared<fiber::script::Script>(std::move(*compiled));
}

fiber::http::HttpHandler make_script_handler(const std::shared_ptr<fiber::script::Script> &script,
                                             std::size_t max_heap_bytes = 0) {
    return [script, max_heap_bytes](fiber::http::HttpExchange &exchange) -> Task<void> {
        fiber::script::GcHeap heap;
        heap.set_max_bytes(max_heap_bytes);
        fiber::http_script::ScriptExchangeCtx ctx{exchange, heap};
        fiber::script::JsValue root = fiber::script::JsValue::make_undefined();
        auto result = co_await script->exec_async(root, &ctx, heap);
        (void) result;
        co_return;
    };
}

struct ClientResult {
    fiber::common::IoErr err = fiber::common::IoErr::None;
    int status_code = 0;
    std::string body;
    std::string content_type;
    std::vector<std::pair<std::string, std::string>> response_headers;
};

struct ClientRequest {
    fiber::http::HttpMethod method = fiber::http::HttpMethod::Get;
    std::string target;
    std::optional<std::string> host = "localhost";
    std::vector<std::pair<std::string, std::string>> headers;
    std::optional<std::string> body;
};

DetachedTask run_http1_client(fiber::event::EventLoop *loop, std::uint16_t port, ClientRequest req,
                              std::promise<ClientResult> *promise) {
    ClientResult result;
    fiber::http::Http1ClientConnection connection(*loop);
    auto connect_result = co_await connection.connect(
            fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), port), std::chrono::seconds(5));
    if (!connect_result) {
        result.err = connect_result.error();
        promise->set_value(std::move(result));
        co_return;
    }

    fiber::mem::BufPool pool;
    fiber::http::HttpHeaders headers(pool);
    if (req.host.has_value()) {
        headers.set("host", *req.host);
    }
    for (const auto &[name, value]: req.headers) {
        headers.add(name, value); // add: repeated names must reach the server as duplicates
    }

    fiber::http::ClientHttp1Exchange exchange(connection, pool);
    fiber::http::Http1RequestHead head;
    head.method = req.method;
    head.target = req.target;
    head.headers = &headers;
    bool end_stream = true;
    if (req.body) {
        head.body = fiber::http::HttpBodySpec::ContentLength(req.body->size());
        end_stream = false;
    }

    auto send_result = co_await exchange.send_header(head, end_stream);
    if (!send_result) {
        result.err = send_result.error();
        promise->set_value(std::move(result));
        co_return;
    }
    if (req.body) {
        auto write_result = co_await exchange.write_all(reinterpret_cast<const std::uint8_t *>(req.body->data()),
                                                        req.body->size(), true);
        if (!write_result) {
            result.err = write_result.error();
            promise->set_value(std::move(result));
            co_return;
        }
    }

    auto header_result = co_await exchange.read_header();
    if (!header_result) {
        result.err = header_result.error();
        promise->set_value(std::move(result));
        co_return;
    }
    result.status_code = (*header_result)->status_code;
    result.content_type = std::string((*header_result)->headers.get("content-type"));
    for (const fiber::http::HttpHeaders::HeaderField &field: (*header_result)->headers) {
        result.response_headers.emplace_back(std::string(field.name_view()), std::string(field.value_view()));
    }

    auto body_result = co_await read_body_to_string(exchange);
    if (!body_result) {
        result.err = body_result.error();
        promise->set_value(std::move(result));
        co_return;
    }
    result.body = std::move(*body_result);
    promise->set_value(std::move(result));
}

struct ServerFixture {
    fiber::event::EventLoopGroup group{1};
    fiber::http::Server *server = nullptr;
    std::uint16_t port = 0;

    void start(fiber::http::HttpHandler handler) {
        group.start();
        std::promise<std::uint16_t> port_promise;
        std::promise<fiber::http::Server *> server_promise;
        auto port_future = port_promise.get_future();
        auto server_future = server_promise.get_future();
        fiber::async::spawn(group.at(0), [&]() {
            return start_http_server(&group.at(0), std::move(handler), &port_promise, &server_promise);
        });
        server = server_future.get();
        port = port_future.get();
        ASSERT_NE(server, nullptr);
        ASSERT_NE(port, 0);
    }

    ClientResult request(ClientRequest req) {
        std::promise<ClientResult> client_promise;
        auto client_future = client_promise.get_future();
        fiber::async::spawn(group.at(0),
                            [&]() { return run_http1_client(&group.at(0), port, std::move(req), &client_promise); });
        return client_future.get();
    }

    void stop() {
        std::promise<void> close_promise;
        auto close_future = close_promise.get_future();
        fiber::async::spawn(group.at(0), [&]() { return close_server_on_loop(server, &close_promise); });
        close_future.get();
        group.stop();
        group.join();
        delete server;
    }
};

bool contains(std::string_view haystack, std::string_view needle) {
    return haystack.find(needle) != std::string_view::npos;
}

// ---- Route-variable ($path/$query/$header/$cookie/$req) test helpers ----

// Compiles a script against a per-location constant builder seeded with path_var_names and a
// fresh StdLibrary with the HTTP functions. The immutable package owns constant userdata.
struct CompiledRouteScript {
    std::shared_ptr<fiber::script::Script> script; // nullptr on compile failure
    std::shared_ptr<const fiber::http_script::ConstPackage> const_package;
    std::shared_ptr<fiber::script::std_lib::StdLibrary> shared_lib;
    std::shared_ptr<fiber::http_script::ExchangeConstExtension> exchange_extension;
    std::shared_ptr<fiber::http_script::RouteScriptExtension> route_extension;
    bool ok = false;
    std::string error;
};

CompiledRouteScript compile_route_script(std::string_view source, const std::vector<std::string> &path_var_names) {
    CompiledRouteScript out;
    out.shared_lib = std::make_shared<fiber::script::std_lib::StdLibrary>();
    fiber::http_script::register_http_functions_to_lib(*out.shared_lib);
    out.exchange_extension = std::make_shared<fiber::http_script::ExchangeConstExtension>();
    out.route_extension = std::make_shared<fiber::http_script::RouteScriptExtension>();
    out.shared_lib->add_ext_ops(out.exchange_extension.get(), fiber::http_script::ExchangeConstExtension::ops());
    out.shared_lib->add_ext_ops(out.route_extension.get(), fiber::http_script::RouteScriptExtension::ops());
    fiber::http_script::ConstPackage::Builder constants;
    fiber::http_script::RouteScriptExtension::CompileScope compile_scope(*out.route_extension, constants,
                                                                         path_var_names, true);
    auto compiled = fiber::script::compile_script(*out.shared_lib, source);
    if (!compiled) {
        out.error = std::string(compiled.error().message);
        return out; // script stays nullptr, ok stays false
    }
    out.script = std::make_shared<fiber::script::Script>(std::move(*compiled));
    out.const_package = constants.build();
    if (!out.const_package) {
        out.error = "failed to build constant package";
        out.script.reset();
        return out;
    }
    out.ok = true;
    return out;
}

// Route matcher context that collects path vars (mirrors lite_nginx LocationMatchContext).
struct RouteMatchCollector {
    bool matched(std::uint32_t /*unused*/, const std::uint32_t & /*unused*/) { return true; }
    void add_path_var(std::string_view name, std::string_view value) { vars.emplace_back(name, value); }
    void pop_path_var() {
        if (!vars.empty()) {
            vars.pop_back();
        }
    }
    std::vector<std::pair<std::string_view, std::string_view>> vars;
};

struct TestRouteVarDefiner {
    void add_path_var_definer(int & /*unused*/, std::string_view /*unused*/, std::uint32_t /*unused*/) {}
    std::uint32_t on_route_mount(std::uint32_t /*unused*/, std::string_view /*unused*/, int & /*unused*/) { return 0; }
};

// Builds a handler that matches the request path against `pattern` (collecting path vars)
// and feeds the captures to the script's ScriptExchangeCtx.
fiber::http::HttpHandler make_route_script_handler(const CompiledRouteScript &compiled, std::string_view pattern) {
    auto matcher = std::make_shared<fiber::util::RoutePathMatcher<std::uint32_t>>();
    TestRouteVarDefiner definer;
    fiber::util::RoutePathMatcher<std::uint32_t>::Builder<int, TestRouteVarDefiner> builder(definer);
    EXPECT_TRUE(builder.add_route(pattern, 0));
    *matcher = builder.build();
    auto script = compiled.script;
    auto const_package = compiled.const_package;
    auto exchange_extension = compiled.exchange_extension;
    auto route_extension = compiled.route_extension;
    auto shared_lib = compiled.shared_lib;
    return [script, const_package, matcher, exchange_extension, route_extension,
            shared_lib](fiber::http::HttpExchange &exchange) -> Task<void> {
        fiber::script::GcHeap heap;
        fiber::http_script::ScriptExchangeCtx ctx{
                exchange, heap, fiber::http_script::ScriptConnectionInfo{.scheme = "http", .tls = false}};
        RouteMatchCollector mc;
        std::string_view path = exchange.uri().path;
        (void) matcher->match_path(path, mc);
        ctx.set_path_vars(mc.vars);
        fiber::script::JsValue root = fiber::script::JsValue::make_undefined();
        auto result = co_await script->exec_async(root, &ctx, heap);
        (void) result;
        if (!ctx.response_header_sent()) {
            fiber::http::HttpHeaders headers(exchange.pool());
            headers.set("Content-Type", "text/plain");
            co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 500,
                    .headers = &headers,
                    .body = fiber::http::HttpBodySpec::ContentLength(0),
                    .connection_mode = fiber::http::ResponseConnectionMode::Auto,
                    .end_stream = true,
            });
        }
        co_return;
    };
}

} // namespace

TEST(HttpScriptFuncsTest, RequestViewsAndSendJson) {
    ServerFixture s;
    auto script = compile_http_script(
            "let h = req.getHeader();"
            "let q = req.getQuery();"
            "let c = req.getCookie();"
            "resp.sendJson(200, {"
            "method: req.getMethod(), path: req.getPath(), uri: req.getUri(), qstr: req.getQueryStr(),"
            "xtest: req.getHeader(\"x-test\"), qa: q.a, qb: q.b, session: c.session, theme: c.theme, host: h.host"
            "});");
    ASSERT_NE(script, nullptr);
    s.start(make_script_handler(script));

    ClientRequest req;
    req.method = fiber::http::HttpMethod::Get;
    req.target = "/script?a=1&b=2";
    req.headers = {{"x-test", "hello"}, {"cookie", "session=abc; theme=dark"}};
    ClientResult result = s.request(std::move(req));

    EXPECT_EQ(result.err, fiber::common::IoErr::None);
    EXPECT_EQ(result.status_code, 200);
    EXPECT_EQ(result.content_type, "application/json");
    EXPECT_TRUE(contains(result.body, "\"method\":\"GET\"")) << result.body;
    EXPECT_TRUE(contains(result.body, "\"path\":\"/script\"")) << result.body;
    EXPECT_TRUE(contains(result.body, "\"uri\":\"/script?a=1&b=2\"")) << result.body;
    EXPECT_TRUE(contains(result.body, "\"qstr\":\"a=1&b=2\"")) << result.body;
    EXPECT_TRUE(contains(result.body, "\"xtest\":\"hello\"")) << result.body;
    EXPECT_TRUE(contains(result.body, "\"qa\":\"1\"")) << result.body;
    EXPECT_TRUE(contains(result.body, "\"qb\":\"2\"")) << result.body;
    EXPECT_TRUE(contains(result.body, "\"session\":\"abc\"")) << result.body;
    EXPECT_TRUE(contains(result.body, "\"theme\":\"dark\"")) << result.body;
    EXPECT_TRUE(contains(result.body, "\"host\":\"localhost\"")) << result.body;

    s.stop();
}

// The request body is a one-shot stream: a second consumer must fail loudly, not see an
// empty body it could mistake for what the client sent.
TEST(HttpScriptFuncsTest, RequestBodyCanOnlyBeConsumedOnce) {
    constexpr std::string_view kProbe = "try { %s; resp.sendJson(200, {second: \"returned\"}); }"
                                        "catch (e) { resp.sendJson(200, {second: \"threw\"}); }";
    const std::pair<std::string, std::string> cases[] = {
            {"req.readBinary();", "req.readBinary()"}, {"req.discardBody();", "req.readBinary()"},
            {"req.readBinary();", "req.readJson()"},   {"req.discardBody();", "req.readJson()"},
            {"req.readJson();", "req.readBinary()"},
    };
    for (const auto &[first, second]: cases) {
        std::string source = first;
        std::string probe(kProbe);
        probe.replace(probe.find("%s"), 2, second);
        source += probe;

        ServerFixture s;
        auto script = compile_http_script(source);
        ASSERT_NE(script, nullptr);
        s.start(make_script_handler(script));

        ClientRequest req;
        req.method = fiber::http::HttpMethod::Post;
        req.target = "/script";
        req.body = "{\"a\":1}";
        ClientResult result = s.request(std::move(req));

        EXPECT_EQ(result.status_code, 200) << source;
        EXPECT_TRUE(contains(result.body, "\"second\":\"threw\"")) << source << " -> " << result.body;
        s.stop();
    }
}

std::string patterned_body(std::size_t len) {
    std::string body(len, '\0');
    for (std::size_t i = 0; i < len; ++i) {
        body[i] = static_cast<char>(((i * 31U) + (i >> 8)) & 0xFFU);
    }
    return body;
}

ClientResult post_to_script(std::string_view source, std::size_t max_heap_bytes, std::string body) {
    ServerFixture s;
    auto script = compile_http_script(source);
    EXPECT_NE(script, nullptr);
    s.start(make_script_handler(script, max_heap_bytes));
    ClientRequest req;
    req.method = fiber::http::HttpMethod::Post;
    req.target = "/script";
    req.body = std::move(body);
    ClientResult result = s.request(std::move(req));
    s.stop();
    return result;
}

// Larger than one 64 KiB read, so the binary stays rooted across several suspensions.
TEST(HttpScriptFuncsTest, ReadBinaryCopiesAKnownLengthBodyAcrossReads) {
    const std::string body = patterned_body(std::size_t{300} * 1024);
    ClientResult result = post_to_script("resp.send(200, req.readBinary());", std::size_t{1024} * 1024, body);
    EXPECT_EQ(result.status_code, 200);
    EXPECT_EQ(result.body.size(), body.size());
    EXPECT_TRUE(result.body == body);
}

TEST(HttpScriptFuncsTest, ReadBinarySurvivesLaterCollections) {
    const std::string body = patterned_body(std::size_t{100} * 1024);
    ClientResult result = post_to_script("let b = req.readBinary();"
                                         "let g = strings.repeat(\"x\", 8000000);"
                                         "g = strings.repeat(\"y\", 8000000);"
                                         "g = strings.repeat(\"z\", 8000000);"
                                         "resp.send(200, b);",
                                         0, body);
    EXPECT_EQ(result.status_code, 200);
    EXPECT_TRUE(result.body == body);
}

TEST(HttpScriptFuncsTest, ReadBinaryOfAnEmptyBodyIsEmpty) {
    ClientResult result = post_to_script("resp.sendJson(200, {size: length(req.readBinary())});", 1024, "");
    EXPECT_EQ(result.status_code, 200);
    EXPECT_TRUE(contains(result.body, "\"size\":0")) << result.body;
}

// A heap close to its limit must not turn "no body" into a refusal.
TEST(HttpScriptFuncsTest, ReadBinaryOfAnEmptyBodyIgnoresAFullHeap) {
    ClientResult result = post_to_script("let keep = strings.repeat(\"x\", 3000);"
                                         "resp.sendJson(200, {size: length(req.readBinary()), keep: length(keep)});",
                                         4096, "");
    EXPECT_EQ(result.status_code, 200);
    EXPECT_TRUE(contains(result.body, "\"size\":0")) << result.body;
    EXPECT_TRUE(contains(result.body, "\"keep\":3000")) << result.body;
}

std::string json_array_of_arrays(std::size_t count) {
    std::string body = "[";
    for (std::size_t i = 0; i < count; ++i) {
        body += "[],";
    }
    body.back() = ']';
    return body;
}

constexpr std::string_view kReadJsonProbe = "try { let v = req.readJson(); resp.sendJson(200, {n: length(v)}); }"
                                            "catch (e) { resp.sendJson(200, {caught: e}); }";

TEST(HttpScriptFuncsTest, ReadJsonDecodesABodySpanningReads) {
    ClientResult result = post_to_script(kReadJsonProbe, 0, json_array_of_arrays(100000));
    EXPECT_EQ(result.status_code, 200);
    EXPECT_TRUE(contains(result.body, "\"n\":100000")) << result.body;
}

TEST(HttpScriptFuncsTest, ReadJsonDecodesAStringSpanningReads) {
    ClientResult result = post_to_script(kReadJsonProbe, 0, "\"" + std::string(std::size_t{300} * 1024, 'a') + "\"");
    EXPECT_EQ(result.status_code, 200);
    EXPECT_TRUE(contains(result.body, "\"n\":307200")) << result.body;
}

// The text is not what the limit protects: only what it decodes to counts.
TEST(HttpScriptFuncsTest, ReadJsonOfMostlyWhitespaceFitsAFarSmallerHeap) {
    ClientResult result = post_to_script("resp.sendJson(200, {v: req.readJson()});", 8192,
                                         std::string(std::size_t{200} * 1024, ' ') + "7");
    EXPECT_EQ(result.status_code, 200);
    EXPECT_TRUE(contains(result.body, "\"v\":7")) << result.body;
}

TEST(HttpScriptFuncsTest, ReadJsonThatOutgrowsTheHeapThrowsCatchably) {
    ClientResult result = post_to_script(kReadJsonProbe, std::size_t{64} * 1024, json_array_of_arrays(20000));
    EXPECT_EQ(result.status_code, 200);
    EXPECT_TRUE(contains(result.body, "OutOfMemory")) << result.body;
}

TEST(HttpScriptFuncsTest, ReadJsonRefusesAStringThatCannotFit) {
    ClientResult result = post_to_script(kReadJsonProbe, std::size_t{16} * 1024,
                                         "\"" + std::string(std::size_t{300} * 1024, 'a') + "\"");
    EXPECT_EQ(result.status_code, 200);
    EXPECT_TRUE(contains(result.body, "OutOfMemory")) << result.body;
}

// Decoding cannot collect, so garbage has to be reclaimed before a chunk that may not fit.
TEST(HttpScriptFuncsTest, ReadJsonReclaimsWhatTheScriptLeftBehind) {
    ClientResult result = post_to_script("strings.repeat(\"x\", 40000);"
                                         "strings.repeat(\"y\", 10000);"
                                         "resp.sendJson(200, {n: length(req.readJson())});",
                                         std::size_t{64} * 1024, json_array_of_arrays(500));
    EXPECT_EQ(result.status_code, 200);
    EXPECT_TRUE(contains(result.body, "\"n\":500")) << result.body;
}

// Counts what is read before the body is given up. The response cannot show this: without a
// limit on a token spanning reads, the outcome is the same, after holding the whole token.
class WatchedBody {
public:
    explicit WatchedBody(fiber::http::HttpExchange &exchange) noexcept : exchange_(exchange) {}

    Task<fiber::common::IoResult<fiber::mem::IoBufChain>> read_body(std::size_t max_bytes,
                                                                    std::chrono::milliseconds timeout) noexcept {
        read_timeout_ = timeout;
        auto result = co_await exchange_.read_body(max_bytes, timeout);
        if (result) {
            bytes_read_ += result->readable_bytes();
        }
        co_return result;
    }

    Task<fiber::common::IoResult<void>> discard_body(std::chrono::milliseconds timeout) noexcept {
        discarded_after_ = bytes_read_;
        co_return co_await exchange_.discard_body(timeout);
    }

    fiber::common::IoResult<void> abort(fiber::common::IoErr reason) noexcept { return exchange_.abort(reason); }

    [[nodiscard]] std::size_t discarded_after() const noexcept { return discarded_after_; }
    [[nodiscard]] std::chrono::milliseconds read_timeout() const noexcept { return read_timeout_; }

private:
    fiber::http::HttpExchange &exchange_;
    std::size_t bytes_read_ = 0;
    std::size_t discarded_after_ = 0;
    std::chrono::milliseconds read_timeout_{0};
};

TEST(HttpScriptFuncsTest, ReadJsonGivesUpOnALongTokenAsSoonAsItCannotFit) {
    constexpr std::size_t kHeapLimit = std::size_t{16} * 1024;
    constexpr std::size_t kTokenBytes = std::size_t{1024} * 1024;
    ServerFixture s;
    auto script = compile_http_script(kReadJsonProbe);
    ASSERT_NE(script, nullptr);
    auto discarded_after = std::make_shared<std::atomic<std::size_t>>(0);
    s.start([script, discarded_after](fiber::http::HttpExchange &exchange) -> Task<void> {
        fiber::script::GcHeap heap;
        heap.set_max_bytes(kHeapLimit);
        WatchedBody body(exchange);
        fiber::http_script::ScriptExchangeCtx ctx{exchange, heap, fiber::http_script::ScriptConnectionInfo{},
                                                  fiber::http_script::make_script_request_body(body)};
        fiber::script::JsValue root = fiber::script::JsValue::make_undefined();
        auto result = co_await script->exec_async(root, &ctx, heap);
        (void) result;
        discarded_after->store(body.discarded_after());
        co_return;
    });

    ClientRequest req;
    req.method = fiber::http::HttpMethod::Post;
    req.target = "/script";
    req.body = "\"" + std::string(kTokenBytes, 'a') + "\"";
    ClientResult result = s.request(std::move(req));
    s.stop();

    EXPECT_TRUE(contains(result.body, "OutOfMemory")) << result.body;
    EXPECT_GT(discarded_after->load(), 0U);
    EXPECT_LT(discarded_after->load(), kTokenBytes / 2);
}

class LoopbackUpstream final : public fiber::http_script::HttpUpstreamConnection {
public:
    explicit LoopbackUpstream(fiber::event::EventLoop &loop) : connection_(loop) {}

    [[nodiscard]] fiber::http::Http1ClientConnection &connection() noexcept override { return connection_; }
    [[nodiscard]] std::string_view host_header() const noexcept override { return "upstream"; }

private:
    fiber::http::Http1ClientConnection connection_;
};

class LoopbackServices final : public fiber::http_script::HttpScriptServices {
public:
    explicit LoopbackServices(std::uint16_t port) noexcept : port_(port) {}

    [[nodiscard]] Task<fiber::common::IoResult<std::unique_ptr<fiber::http_script::HttpUpstreamConnection>>>
    acquire(const fiber::http_script::HttpTargetSpec & /*target*/,
            std::chrono::milliseconds timeout) noexcept override {
        auto upstream = std::make_unique<LoopbackUpstream>(fiber::event::EventLoop::current());
        auto connected = co_await upstream->connection().connect(
                fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), port_), timeout);
        if (!connected) {
            co_return std::unexpected(connected.error());
        }
        co_return std::unique_ptr<fiber::http_script::HttpUpstreamConnection>(std::move(upstream));
    }

private:
    std::uint16_t port_;
};

// Forwards to the exchange, noting the timeout of the last body write.
class WatchedResponse {
public:
    explicit WatchedResponse(fiber::http::HttpExchange &exchange) noexcept :
        inner_(fiber::http::make_http_response_writer(exchange)) {}

    [[nodiscard]] fiber::http::HttpResponseWriter writer() noexcept { return {this, kOps}; }
    [[nodiscard]] std::chrono::milliseconds write_timeout() const noexcept { return write_timeout_; }

private:
    using Written = Task<fiber::common::IoResult<std::size_t>>;

    static WatchedResponse *self(void *ctx) noexcept { return static_cast<WatchedResponse *>(ctx); }
    static Task<fiber::common::IoResult<void>>
    send_header(void *ctx, const fiber::http::OutgoingHeaderBlockView &header, std::chrono::milliseconds timeout) {
        return self(ctx)->inner_.send_header(header, timeout);
    }
    static Written write_all_chain(void *ctx, fiber::mem::IoBufChain chunk,
                                   std::chrono::milliseconds timeout) noexcept {
        return self(ctx)->inner_.write_all(std::move(chunk), timeout);
    }
    static Written write_all_bytes(void *ctx, const std::uint8_t *buf, std::size_t len, bool end,
                                   std::chrono::milliseconds timeout) noexcept {
        return self(ctx)->inner_.write_all(buf, len, end, timeout);
    }
    static Written write_chain(void *ctx, fiber::mem::IoBufChain &chunk, std::chrono::milliseconds timeout) noexcept {
        self(ctx)->write_timeout_ = timeout;
        return self(ctx)->inner_.write(chunk, timeout);
    }
    static Written write_bytes(void *ctx, const std::uint8_t *buf, std::size_t len, bool end,
                               std::chrono::milliseconds timeout) noexcept {
        self(ctx)->write_timeout_ = timeout;
        return self(ctx)->inner_.write(buf, len, end, timeout);
    }
    static Task<fiber::common::IoResult<void>> flush(void *ctx, std::chrono::milliseconds timeout) noexcept {
        return self(ctx)->inner_.flush(timeout);
    }
    static fiber::common::IoResult<void> abort(void *ctx, fiber::common::IoErr reason) noexcept {
        return self(ctx)->inner_.abort(reason);
    }

    static constexpr fiber::http::HttpResponseWriter::Ops kOps{
            .send_header = &send_header,
            .write_all_chain = &write_all_chain,
            .write_all_bytes = &write_all_bytes,
            .write_chain = &write_chain,
            .write_bytes = &write_bytes,
            .flush = &flush,
            .abort = &abort,
    };

    fiber::http::HttpResponseWriter inner_;
    std::chrono::milliseconds write_timeout_{0};
};

struct ProxyPassBodyTimeouts {
    std::chrono::milliseconds read{0};
    std::chrono::milliseconds write{0};
};

// What proxyPass passes when it moves a body. No test can wait out the real timeouts, and with
// none at all a stalled client would hold the upstream connection forever.
ProxyPassBodyTimeouts proxy_pass_body_timeouts(std::string_view options) {
    ServerFixture upstream;
    auto echo = compile_http_script("resp.send(200, req.readBinary());");
    EXPECT_NE(echo, nullptr);
    upstream.start(make_script_handler(echo));

    std::string source = "directive svc = http \"@backend\"; svc.proxyPass(";
    source.append(options);
    source.append(");");
    auto compiled = compile_route_script(source, {});
    EXPECT_TRUE(compiled.ok) << compiled.error;

    LoopbackServices services(upstream.port);
    auto read_timeout = std::make_shared<std::atomic<std::int64_t>>(0);
    auto write_timeout = std::make_shared<std::atomic<std::int64_t>>(0);
    ServerFixture front;
    front.start([&compiled, &services, read_timeout, write_timeout](fiber::http::HttpExchange &exchange) -> Task<void> {
        fiber::script::GcHeap heap;
        WatchedBody body(exchange);
        WatchedResponse response(exchange);
        fiber::http_script::ScriptExchangeCtx ctx{exchange, heap, fiber::http_script::ScriptConnectionInfo{},
                                                  fiber::http_script::make_script_request_body(body)};
        ctx.set_response_writer(response.writer());
        ctx.set_services(&services);
        fiber::script::JsValue root = fiber::script::JsValue::make_undefined();
        auto result = co_await compiled.script->exec_async(root, &ctx, heap);
        (void) result;
        read_timeout->store(body.read_timeout().count());
        write_timeout->store(response.write_timeout().count());
        co_return;
    });

    ClientRequest req;
    req.method = fiber::http::HttpMethod::Post;
    req.target = "/x";
    req.body = "payload";
    ClientResult result = front.request(std::move(req));
    EXPECT_EQ(result.status_code, 200) << result.body;
    EXPECT_EQ(result.body, "payload");
    front.stop();
    upstream.stop();
    return {.read = std::chrono::milliseconds(read_timeout->load()),
            .write = std::chrono::milliseconds(write_timeout->load())};
}

TEST(HttpScriptFuncsTest, ProxyPassBodyReadsWaitAtLeastAMinute) {
    EXPECT_EQ(proxy_pass_body_timeouts("").read, std::chrono::seconds(60));
    EXPECT_EQ(proxy_pass_body_timeouts("{timeout: 500}").read, std::chrono::seconds(60));
    EXPECT_EQ(proxy_pass_body_timeouts("{timeout: 90000}").read, std::chrono::seconds(90));
}

TEST(HttpScriptFuncsTest, ProxyPassResponseBodyWritesWaitThirtySecondsWhateverTheTimeout) {
    EXPECT_EQ(proxy_pass_body_timeouts("").write, std::chrono::seconds(30));
    EXPECT_EQ(proxy_pass_body_timeouts("{timeout: 500}").write, std::chrono::seconds(30));
    EXPECT_EQ(proxy_pass_body_timeouts("{timeout: 90000}").write, std::chrono::seconds(30));
}

// Exercises the IoBuf / IoBufChain request-target, form/JSON/string/binary request body,
// and multi-node response-body paths in http.request.
TEST(HttpScriptFuncsTest, HttpRequestTargetsBodiesAndMultiNodeResponse) {
    ServerFixture upstream;
    auto echo = compile_http_script("let b = req.readBinary();"
                                    "resp.setHeader(\"X-Seen-Uri\", req.getUri());"
                                    "resp.setHeader(\"X-Seen-Method\", req.getMethod());"
                                    "let ct = req.getHeader(\"content-type\");"
                                    "if (ct != null) { resp.setHeader(\"X-Seen-CT\", ct); }"
                                    "resp.send(200, b);");
    ASSERT_NE(echo, nullptr);
    upstream.start(make_script_handler(echo));

    auto run_script = [&](std::string_view source, ClientRequest req = {}) -> ClientResult {
        auto compiled = compile_route_script(source, {});
        EXPECT_TRUE(compiled.ok) << compiled.error;
        if (!compiled.ok) {
            return {};
        }
        LoopbackServices services(upstream.port);
        ServerFixture front;
        front.start([&compiled, &services](fiber::http::HttpExchange &exchange) -> Task<void> {
            fiber::script::GcHeap heap;
            fiber::http_script::ScriptExchangeCtx ctx{exchange, heap};
            ctx.set_services(&services);
            fiber::script::JsValue root = fiber::script::JsValue::make_undefined();
            auto result = co_await compiled.script->exec_async(root, &ctx, heap);
            (void) result;
            co_return;
        });
        if (req.target.empty()) {
            req.target = "/run";
        }
        ClientResult result = front.request(std::move(req));
        front.stop();
        return result;
    };

    // 1. Object query + form-urlencoded body (arrays expand to repeated keys, special chars encoded).
    {
        ClientResult res = run_script("directive svc = http \"@backend\";"
                                      "let r = svc.request({"
                                      "  method: \"POST\","
                                      "  path: \"/submit\","
                                      "  query: {a: \"1 2\", tags: [\"x&y\", \"z\"], empty: []},"
                                      "  headers: {\"Content-Type\": \"application/x-www-form-urlencoded\"},"
                                      "  body: {k: \"v=1\", arr: [1, 2]}, "
                                      "  includeHeaders: true"
                                      "});"
                                      "resp.setHeader(\"X-Seen-Uri\", r.headers[\"X-Seen-Uri\"]);"
                                      "resp.setHeader(\"X-Seen-Method\", r.headers[\"X-Seen-Method\"]);"
                                      "resp.setHeader(\"X-Seen-CT\", r.headers[\"X-Seen-CT\"]);"
                                      "resp.send(r.status, r.body);");
        EXPECT_EQ(res.status_code, 200) << res.body;
        EXPECT_EQ(res.body, "k=v%3D1&arr=1&arr=2");
        auto find_header = [&](std::string_view name) -> std::string_view {
            for (const auto &[k, v]: res.response_headers) {
                if (k == name) {
                    return v;
                }
            }
            return {};
        };
        EXPECT_EQ(find_header("X-Seen-Uri"), "/submit?a=1+2&tags=x%26y&tags=z");
        EXPECT_EQ(find_header("X-Seen-Method"), "POST");
        EXPECT_EQ(find_header("X-Seen-CT"), "application/x-www-form-urlencoded");
    }

    // 2. Large (>32 KiB) JSON body spans multiple IoBufChain nodes on both send and response receive.
    {
        ClientResult res = run_script("directive svc = http \"@backend\";"
                                      "let big = strings.repeat(\"0123456789abcdef\", 2500);"
                                      "let r = svc.request({"
                                      "  method: \"POST\","
                                      "  url: \"/large?raw=1\","
                                      "  body: {payload: big},"
                                      "  includeHeaders: true"
                                      "});"
                                      "resp.setHeader(\"X-Seen-Uri\", r.headers[\"X-Seen-Uri\"]);"
                                      "resp.send(200, r.body);");
        EXPECT_EQ(res.status_code, 200);
        std::string expected = R"({"payload":")";
        for (int i = 0; i < 2500; ++i) {
            expected += "0123456789abcdef";
        }
        expected += "\"}";
        EXPECT_EQ(res.body.size(), expected.size());
        EXPECT_EQ(res.body, expected);
    }

    // 3. String and Binary bodies borrow zero-copy and send exact Content-Length.
    {
        ClientResult res1 = run_script(
                "directive svc = http \"@backend\";"
                "let r1 = svc.request({method: \"POST\", path: \"/str\", body: \"hello world\", includeHeaders: true});"
                "resp.setHeader(\"X-Seen-CT\", r1.headers[\"X-Seen-CT\"]);"
                "resp.send(r1.status, r1.body);");
        EXPECT_EQ(res1.status_code, 200) << res1.body;
        EXPECT_EQ(res1.body, "hello world");
        bool saw_text_ct = false;
        for (const auto &[k, v]: res1.response_headers) {
            if (k == "X-Seen-CT" && v == "text/plain;charset=utf-8") {
                saw_text_ct = true;
            }
        }
        EXPECT_TRUE(saw_text_ct);

        ClientResult res2 = run_script(
                "directive svc = http \"@backend\";"
                "let r2 = svc.request({method: \"POST\", path: \"/bin\", body: binary.getUtf8Bytes(\"raw-bytes\"), "
                "includeHeaders: true});"
                "resp.setHeader(\"X-Seen-CT\", r2.headers[\"X-Seen-CT\"]);"
                "resp.send(r2.status, r2.body);");
        EXPECT_EQ(res2.status_code, 200) << res2.body;
        EXPECT_EQ(res2.body, "raw-bytes");
        bool saw_bin_ct = false;
        for (const auto &[k, v]: res2.response_headers) {
            if (k == "X-Seen-CT" && v == "application/octet-stream") {
                saw_bin_ct = true;
            }
        }
        EXPECT_TRUE(saw_bin_ct);
    }

    // 4. Host-form url rejection and maxResponseSize cap.
    {
        ClientResult res = run_script(
                "directive svc = http \"@backend\";"
                "let err1 = null;"
                "try { svc.request({url: \"http://example.com/a\"}); } catch (e) { err1 = e; }"
                "let err2 = null;"
                "try { svc.request({method: \"POST\", path: \"/cap\", body: \"0123456789\", maxResponseSize: 4}); } "
                "catch (e) { err2 = e; }"
                "resp.sendJson(200, {err1: err1, err2: err2});");
        EXPECT_EQ(res.status_code, 200) << res.body;
        EXPECT_TRUE(contains(res.body, "http.request: 'url' is the request path?query")) << res.body;
        EXPECT_TRUE(contains(res.body, "response body exceeds maxResponseSize")) << res.body;
    }

    // 5. proxyPass target construction: object query overrides inbound query; empty object clears it.
    {
        ClientRequest req;
        req.method = fiber::http::HttpMethod::Get;
        req.target = "/orig?keep=1";
        ClientResult res = run_script("directive svc = http \"@backend\";"
                                      "svc.proxyPass({path: \"/rewritten\", query: {k: \"a b\"}});",
                                      std::move(req));
        EXPECT_EQ(res.status_code, 200);
        bool matched_uri = false;
        for (const auto &[k, v]: res.response_headers) {
            if (k == "X-Seen-Uri" && v == "/rewritten?k=a+b") {
                matched_uri = true;
            }
        }
        EXPECT_TRUE(matched_uri);
    }

    upstream.stop();
}

std::string json_of(const fiber::script::JsValue &value) {
    std::string out;
    fiber::json::StringSink sink(out);
    fiber::json::Generator gen(sink);
    (void) fiber::script::json::encode_js_value(gen, value);
    return out;
}

// The heap limit makes the second pair fail while the first fits. The view is cached once built,
// so keeping that half-built object would hide the second pair for the rest of the request.
TEST(HttpScriptFuncsTest, QueryOutOfMemoryLeavesNoPartialObjectAndRetries) {
    const std::string large(4096, 'b');
    struct Views {
        fiber::script::JsNodeType refused = fiber::script::JsNodeType::Null;
        std::string retried;
    };
    auto views = std::make_shared<Views>();
    ServerFixture s;
    s.start([views](fiber::http::HttpExchange &exchange) -> Task<void> {
        fiber::script::GcHeap heap;
        fiber::http_script::ScriptExchangeCtx ctx{exchange, heap};
        heap.set_max_bytes(2048);
        views->refused = fiber::script::js_value_type(ctx.query());
        heap.set_max_bytes(0);
        views->retried = json_of(ctx.query());
        (void) co_await ctx.write_empty(204);
        co_return;
    });

    ClientRequest req;
    req.method = fiber::http::HttpMethod::Get;
    req.target = "/x?a=1&b=" + large;
    ClientResult result = s.request(std::move(req));
    s.stop();

    EXPECT_EQ(result.status_code, 204);
    EXPECT_EQ(views->refused, fiber::script::JsNodeType::Undefined);
    EXPECT_EQ(views->retried, "{\"a\":\"1\",\"b\":\"" + large + "\"}");
}

TEST(HttpScriptFuncsTest, ReadJsonReportsBadJsonAsIt) {
    for (std::string_view body: {"{bad", "1 2", "[1,", "\"open"}) {
        ClientResult result = post_to_script(kReadJsonProbe, 0, std::string(body));
        EXPECT_EQ(result.status_code, 200);
        EXPECT_TRUE(contains(result.body, "invalid json body")) << body << " -> " << result.body;
    }
}

TEST(HttpScriptFuncsTest, ReadJsonOfAnEmptyBodySaysSo) {
    ClientResult result = post_to_script(kReadJsonProbe, 0, "");
    EXPECT_EQ(result.status_code, 200);
    EXPECT_TRUE(contains(result.body, "client did not sent body")) << result.body;
}

TEST(HttpScriptFuncsTest, BodyRefusedByReadJsonIsConsumed) {
    ClientResult result = post_to_script("try { req.readJson(); } catch (e) { }"
                                         "try { req.readBinary(); resp.sendJson(200, {second: \"returned\"}); }"
                                         "catch (e) { resp.sendJson(200, {second: e}); }",
                                         0, "{bad" + std::string(100000, 'x'));
    EXPECT_EQ(result.status_code, 200);
    EXPECT_TRUE(contains(result.body, "already consumed")) << result.body;
}

TEST(HttpScriptFuncsTest, ReadBinaryOverTheHeapLimitThrowsCatchably) {
    ClientResult result = post_to_script("try { req.readBinary(); resp.sendJson(200, {read: true}); }"
                                         "catch (e) { resp.sendJson(200, {caught: e}); }",
                                         1024, patterned_body(4096));
    EXPECT_EQ(result.status_code, 200);
    EXPECT_TRUE(contains(result.body, "OutOfMemory")) << result.body;
    EXPECT_FALSE(contains(result.body, "\"read\":true")) << result.body;
}

TEST(HttpScriptFuncsTest, RefusedBodyIsConsumedForLaterReads) {
    ClientResult result = post_to_script("try { req.readBinary(); } catch (e) { }"
                                         "try { req.readBinary(); resp.sendJson(200, {second: \"returned\"}); }"
                                         "catch (e) { resp.sendJson(200, {second: e}); }",
                                         1024, patterned_body(4096));
    EXPECT_EQ(result.status_code, 200);
    EXPECT_TRUE(contains(result.body, "already consumed")) << result.body;
}

TEST(HttpScriptFuncsTest, HeapLimitCollectsGarbageBeforeRefusingABody) {
    const std::string body = patterned_body(std::size_t{500} * 1024);
    ClientResult result = post_to_script("strings.repeat(\"x\", 900000); resp.send(200, req.readBinary());",
                                         std::size_t{1024} * 1024, body);
    EXPECT_EQ(result.status_code, 200);
    EXPECT_TRUE(result.body == body);
}

// A >16KiB JSON body spans multiple sink nodes: the chain-encoded response must arrive
// byte-exact with a correct Content-Length (regression for the IoBufChain write_json path,
// including the node-boundary case where a generator token exceeds the tail's tailroom).
TEST(HttpScriptFuncsTest, SendJsonMultiNodeBody) {
    ServerFixture s;
    constexpr int kRepeats = 4200; // 4200 * 8 = 33600 bytes > two sink nodes
    auto script =
            compile_http_script(R"(resp.sendJson(200, strings.repeat("abcdefgh", )" + std::to_string(kRepeats) + "));");
    ASSERT_NE(script, nullptr);
    s.start(make_script_handler(script));

    ClientRequest req;
    req.method = fiber::http::HttpMethod::Get;
    req.target = "/script";
    ClientResult result = s.request(std::move(req));

    EXPECT_EQ(result.err, fiber::common::IoErr::None);
    EXPECT_EQ(result.status_code, 200);
    EXPECT_EQ(result.content_type, "application/json");

    std::string expected = "\"";
    for (int i = 0; i < kRepeats; ++i) {
        expected += "abcdefgh";
    }
    expected += "\"";
    EXPECT_EQ(result.body.size(), expected.size());
    EXPECT_EQ(result.body, expected);

    s.stop();
}

// Companion to SendJsonMultiNodeBody: an array of 2100 small elements encodes as ~2100
// short generator tokens, exercising the progressive tail-fill path (tokens too large for
// the current tail's tailroom roll to a fresh node) instead of one large-token allocation.
TEST(HttpScriptFuncsTest, SendJsonMultiNodeArrayBody) {
    ServerFixture s;
    constexpr int kElements = 2100; // 2100 * 10 + separators > two sink nodes
    auto script = compile_http_script(R"(resp.sendJson(200, strings.split(strings.repeat("abcdefgh,", )" +
                                      std::to_string(kElements - 1) + R"js() + "abcdefgh", ","));)js");
    ASSERT_NE(script, nullptr);
    s.start(make_script_handler(script));

    ClientRequest req;
    req.method = fiber::http::HttpMethod::Get;
    req.target = "/script";
    ClientResult result = s.request(std::move(req));

    EXPECT_EQ(result.err, fiber::common::IoErr::None);
    EXPECT_EQ(result.status_code, 200);

    std::string expected = "[";
    for (int i = 0; i < kElements; ++i) {
        if (i > 0) {
            expected += ",";
        }
        expected += "\"abcdefgh\"";
    }
    expected += "]";
    EXPECT_EQ(result.body.size(), expected.size());
    EXPECT_EQ(result.body, expected);

    s.stop();
}

TEST(HttpScriptFuncsTest, ReadJsonBodyAndEcho) {
    ServerFixture s;
    auto script = compile_http_script("let b = req.readJson();"
                                      "resp.sendJson(200, {name: b.name, n: b.n});");
    ASSERT_NE(script, nullptr);
    s.start(make_script_handler(script));

    ClientRequest req;
    req.method = fiber::http::HttpMethod::Post;
    req.target = "/echo";
    req.headers = {{"content-type", "application/json"}};
    req.body = std::string(R"({"name":"fiber","n":42})");
    ClientResult result = s.request(std::move(req));

    EXPECT_EQ(result.err, fiber::common::IoErr::None) << "err=" << static_cast<int>(result.err);
    EXPECT_EQ(result.status_code, 200) << "body=" << result.body;
    EXPECT_EQ(result.content_type, "application/json");
    EXPECT_TRUE(contains(result.body, "\"name\":\"fiber\"")) << result.body;
    EXPECT_TRUE(contains(result.body, "\"n\":42")) << result.body;

    s.stop();
}

TEST(HttpScriptFuncsTest, SetHeadersAndAddCookieAndSend) {
    ServerFixture s;
    auto script = compile_http_script(
            "resp.setHeader(\"x-from\", \"script\");"
            "resp.addHeader(\"x-multi\", \"a\");"
            "resp.addHeader(\"x-multi\", \"b\");"
            "resp.addCookie({name: \"sid\", value: \"v\", path: \"/\", httpOnly: true, sameSite: \"Lax\"});"
            "resp.send(200, \"plain text body\");");
    ASSERT_NE(script, nullptr);
    s.start(make_script_handler(script));

    ClientRequest req;
    req.method = fiber::http::HttpMethod::Get;
    req.target = "/headers";
    ClientResult result = s.request(std::move(req));

    EXPECT_EQ(result.err, fiber::common::IoErr::None);
    EXPECT_EQ(result.status_code, 200);
    EXPECT_EQ(result.content_type, "text/plain;charset=utf-8");
    EXPECT_EQ(result.body, "plain text body");

    // resp.setHeader -> x-from: script (single, last wins)
    // resp.addHeader -> x-multi: a and x-multi: b (both retained)
    // resp.addCookie -> Set-Cookie with the encoded cookie
    std::vector<std::string> x_multi;
    std::string set_cookie;
    std::string x_from;
    for (const auto &[name, value]: result.response_headers) {
        std::string lower = name;
        std::transform(lower.begin(), lower.end(), lower.begin(), ::tolower);
        if (lower == "x-multi") {
            x_multi.push_back(value);
        } else if (lower == "set-cookie") {
            set_cookie = value;
        } else if (lower == "x-from") {
            x_from = value;
        }
    }
    EXPECT_EQ(x_from, "script");
    ASSERT_EQ(x_multi.size(), 2U);
    EXPECT_EQ(x_multi[0], "a");
    EXPECT_EQ(x_multi[1], "b");
    EXPECT_TRUE(contains(set_cookie, "sid=v")) << set_cookie;
    EXPECT_TRUE(contains(set_cookie, "Path=/")) << set_cookie;
    EXPECT_TRUE(contains(set_cookie, "HttpOnly")) << set_cookie;
    EXPECT_TRUE(contains(set_cookie, "SameSite=Lax")) << set_cookie;

    s.stop();
}

TEST(HttpScriptFuncsTest, AddCookieOversizeValueRejected) {
    // Set-Cookie encoding lands in a fixed 4096-byte stack buffer; a cookie whose encoded
    // form exceeds it (here: a >4KB value) is refused — addCookie returns false and no
    // Set-Cookie header is emitted.
    const std::string big(5000, 'A');
    ServerFixture s;
    auto script = compile_http_script(std::string(R"(var ok = resp.addCookie({name: "big", value: ")") + big +
                                      R"("});resp.send(200, ok ? "yes" : "no");)");
    ASSERT_NE(script, nullptr);
    s.start(make_script_handler(script));

    ClientRequest req;
    req.method = fiber::http::HttpMethod::Get;
    req.target = "/big-cookie";
    ClientResult result = s.request(std::move(req));

    EXPECT_EQ(result.err, fiber::common::IoErr::None);
    EXPECT_EQ(result.status_code, 200);
    EXPECT_EQ(result.body, "no");
    for (const auto &[name, value]: result.response_headers) {
        EXPECT_NE(name, "set-cookie") << value;
    }

    s.stop();
}

// ---- Route-variable ($path/$query/$header/$cookie/$req/$conn) tests ----

TEST(RouteVarTest, PathVarCompileTimeExistence) {
    // $path.id compiles when "id" is a declared path var; $path.missing does not.
    auto ok = compile_route_script("resp.sendJson(200, $path.id);", {"id"});
    EXPECT_TRUE(ok.ok) << ok.error;

    auto missing = compile_route_script("resp.sendJson(200, $path.missing);", {"id"});
    EXPECT_FALSE(missing.ok);
    EXPECT_NE(missing.error.find("constant not found"), std::string::npos) << missing.error;

    // An exact-match location (no path vars) rejects any $path reference at compile time.
    auto none = compile_route_script("resp.sendJson(200, $path.id);", {});
    EXPECT_FALSE(none.ok);
}

TEST(RouteVarTest, SharedExtensionUsesCurrentRouteInfoBeforeCallableCache) {
    fiber::script::std_lib::StdLibrary library;
    fiber::http_script::register_http_functions_to_lib(library);
    fiber::http_script::RouteScriptExtension route_extension;
    library.add_ext_ops(&route_extension, fiber::http_script::RouteScriptExtension::ops());

    const std::vector<std::string> id_path_vars{"id"};
    fiber::http_script::ConstPackage::Builder first_constants;
    {
        fiber::http_script::RouteScriptExtension::CompileScope compile_scope(route_extension, first_constants,
                                                                             id_path_vars, true);
        auto first = fiber::script::compile_script(library, "resp.sendJson(200, $path.id);");
        ASSERT_TRUE(first.has_value()) << first.error().message;
    }
    ASSERT_TRUE(first_constants.build());

    const std::vector<std::string> slug_path_vars{"slug"};
    fiber::http_script::ConstPackage::Builder second_constants;
    {
        fiber::http_script::RouteScriptExtension::CompileScope compile_scope(route_extension, second_constants,
                                                                             slug_path_vars, true);
        auto stale = fiber::script::compile_script(library, "resp.sendJson(200, $path.id);");
        EXPECT_FALSE(stale.has_value());
        auto current = fiber::script::compile_script(library, "resp.sendJson(200, $path.slug);");
        EXPECT_TRUE(current.has_value()) << current.error().message;
    }
    ASSERT_TRUE(second_constants.build());
}

TEST(RouteVarTest, ReqFieldCompileTimeExistence) {
    for (std::string_view field: {"uri", "method", "path", "query", "host"}) {
        std::string src = "resp.sendJson(200, $req.";
        src += field;
        src += ");";
        auto compiled = compile_route_script(src, {});
        EXPECT_TRUE(compiled.ok) << field << ": " << compiled.error;
    }
    auto bad = compile_route_script("resp.sendJson(200, $req.bogus);", {});
    EXPECT_FALSE(bad.ok);
    EXPECT_NE(bad.error.find("constant not found"), std::string::npos) << bad.error;
}

TEST(RouteVarTest, ExchangeFieldsCompileWithoutRouteScopeOrPackageSlots) {
    fiber::script::std_lib::StdLibrary library;
    fiber::http_script::ExchangeConstExtension exchange_extension;
    library.add_ext_ops(&exchange_extension, fiber::http_script::ExchangeConstExtension::ops());

    auto compiled = fiber::script::compile_script(
            library,
            "return [$req.uri, $req.method, $req.path, $req.query, $req.host, $conn.scheme, $conn.http_version];");
    ASSERT_TRUE(compiled.has_value()) << compiled.error().message;

    auto route_compiled = compile_route_script(
            "return [$req.uri, $req.method, $req.path, $req.query, $req.host, $conn.scheme, $conn.http_version];", {});
    ASSERT_TRUE(route_compiled.ok) << route_compiled.error;
    ASSERT_NE(route_compiled.const_package, nullptr);
    EXPECT_TRUE(route_compiled.const_package->empty());
}

TEST(RouteVarTest, ConnectionFieldCompileTimeExistence) {
    for (std::string_view field: {"remote_addr", "remote_port", "local_addr", "local_port", "id", "requests",
                                  "stream_id", "transport", "http_version", "scheme", "tls"}) {
        std::string src = "resp.sendJson(200, $conn.";
        src += field;
        src += ");";
        auto compiled = compile_route_script(src, {});
        EXPECT_TRUE(compiled.ok) << field << ": " << compiled.error;
    }
    for (std::string_view field: {"version", "cipher", "sni", "alpn", "session_resumed", "early_data"}) {
        std::string src = "resp.sendJson(200, $tls.";
        src += field;
        src += ");";
        auto compiled = compile_route_script(src, {});
        EXPECT_TRUE(compiled.ok) << field << ": " << compiled.error;
    }
    auto bad = compile_route_script("resp.sendJson(200, $conn.bogus);", {});
    EXPECT_FALSE(bad.ok);
    EXPECT_NE(bad.error.find("constant not found"), std::string::npos) << bad.error;
    auto bad_tls = compile_route_script("resp.sendJson(200, $tls.bogus);", {});
    EXPECT_FALSE(bad_tls.ok);
    EXPECT_NE(bad_tls.error.find("constant not found"), std::string::npos) << bad_tls.error;
}

TEST(RouteVarTest, ConnectionFieldsDescribeDownstreamConnection) {
    ServerFixture s;
    auto compiled = compile_route_script(
            "resp.sendJson(200, {addr: $conn.remote_addr, port: $conn.remote_port, "
            "localAddr: $conn.local_addr, localPort: $conn.local_port, id: $conn.id, "
            "requests: $conn.requests, streamId: $conn.stream_id, transport: $conn.transport, "
            "version: $conn.http_version, scheme: $conn.scheme, tls: $conn.tls, "
            "tlsVersion: $tls.version, tlsCipher: $tls.cipher, tlsSni: $tls.sni, "
            "tlsAlpn: $tls.alpn, tlsResumed: $tls.session_resumed, tlsEarlyData: $tls.early_data});",
            {});
    ASSERT_TRUE(compiled.ok) << compiled.error;
    s.start(make_route_script_handler(compiled, "/*"));

    ClientRequest req;
    req.method = fiber::http::HttpMethod::Get;
    req.target = "/connection";
    ClientResult result = s.request(std::move(req));

    EXPECT_EQ(result.status_code, 200) << result.body;
    EXPECT_TRUE(contains(result.body, "\"addr\":\"127.0.0.1\"")) << result.body;
    EXPECT_TRUE(contains(result.body, "\"port\":")) << result.body;
    EXPECT_TRUE(contains(result.body, "\"localAddr\":\"127.0.0.1\"")) << result.body;
    EXPECT_TRUE(contains(result.body, "\"localPort\":" + std::to_string(s.port))) << result.body;
    EXPECT_TRUE(contains(result.body, "\"requests\":1")) << result.body;
    EXPECT_TRUE(contains(result.body, "\"streamId\":0")) << result.body;
    EXPECT_TRUE(contains(result.body, "\"transport\":\"tcp\"")) << result.body;
    EXPECT_TRUE(contains(result.body, "\"version\":\"HTTP/1.1\"")) << result.body;
    EXPECT_TRUE(contains(result.body, "\"scheme\":\"http\"")) << result.body;
    EXPECT_TRUE(contains(result.body, "\"tls\":false")) << result.body;
    EXPECT_TRUE(contains(result.body, "\"tlsVersion\":null")) << result.body;
    EXPECT_TRUE(contains(result.body, "\"tlsCipher\":null")) << result.body;
    EXPECT_TRUE(contains(result.body, "\"tlsSni\":null")) << result.body;
    EXPECT_TRUE(contains(result.body, "\"tlsAlpn\":null")) << result.body;
    EXPECT_TRUE(contains(result.body, "\"tlsResumed\":null")) << result.body;
    EXPECT_TRUE(contains(result.body, "\"tlsEarlyData\":null")) << result.body;
    s.stop();
}

TEST(RouteVarTest, ExchangeStringsBorrowRequestMemoryAndCacheRemoteAddress) {
    fiber::script::std_lib::StdLibrary library;
    fiber::http_script::ExchangeConstExtension exchange_extension;
    library.add_ext_ops(&exchange_extension, fiber::http_script::ExchangeConstExtension::ops());
    const auto *path_constant = library.resolve_constant("$req", "path");
    const auto *remote_addr_constant = library.resolve_constant("$conn", "remote_addr");
    ASSERT_NE(path_constant, nullptr);
    ASSERT_NE(remote_addr_constant, nullptr);

    ServerFixture s;
    s.start([path_constant, remote_addr_constant](fiber::http::HttpExchange &exchange) -> Task<void> {
        fiber::script::GcHeap heap;
        fiber::http_script::ScriptExchangeCtx context{
                exchange, heap, fiber::http_script::ScriptConnectionInfo{.scheme = "http", .tls = false}};
        fiber::script::Library::HostCallFrame frame(heap, fiber::script::JsValue::make_undefined(), &context);

        auto path = path_constant->constant(path_constant->userdata, frame);
        EXPECT_TRUE(path.is_success());
        if (!path.is_success()) {
            (void) co_await context.write_empty(500);
            co_return;
        }
        EXPECT_TRUE(fiber::script::js_value_is_borrowed_string(path.value()));
        if (!fiber::script::js_value_is_borrowed_string(path.value())) {
            (void) co_await context.write_empty(500);
            co_return;
        }
        const fiber::script::NativeStr path_string = fiber::script::js_value_native_string(path.value());
        EXPECT_EQ(path_string.data, exchange.uri().path.data());
        EXPECT_EQ(path_string.len, exchange.uri().path.size());

        auto first_remote = remote_addr_constant->constant(remote_addr_constant->userdata, frame);
        auto second_remote = remote_addr_constant->constant(remote_addr_constant->userdata, frame);
        EXPECT_TRUE(first_remote.is_success());
        EXPECT_TRUE(second_remote.is_success());
        if (!first_remote.is_success() || !second_remote.is_success()) {
            (void) co_await context.write_empty(500);
            co_return;
        }
        EXPECT_TRUE(fiber::script::js_value_is_borrowed_string(first_remote.value()));
        EXPECT_TRUE(fiber::script::js_value_is_borrowed_string(second_remote.value()));
        if (!fiber::script::js_value_is_borrowed_string(first_remote.value()) ||
            !fiber::script::js_value_is_borrowed_string(second_remote.value())) {
            (void) co_await context.write_empty(500);
            co_return;
        }
        const fiber::script::NativeStr first_string = fiber::script::js_value_native_string(first_remote.value());
        const fiber::script::NativeStr second_string = fiber::script::js_value_native_string(second_remote.value());
        EXPECT_EQ(first_string.data, second_string.data);
        EXPECT_EQ(first_string.len, second_string.len);

        (void) co_await context.write_empty(204);
    });

    ClientRequest req;
    req.method = fiber::http::HttpMethod::Get;
    req.target = "/native";
    ClientResult result = s.request(std::move(req));
    EXPECT_EQ(result.status_code, 204);
    s.stop();
}

TEST(RouteVarTest, ReqHostNormalizesAndCachesSeparatelyFromRawHeader) {
    ServerFixture s;
    auto compiled = compile_route_script("resp.sendJson(200, {host: $req.host, raw: $header.host});", {});
    ASSERT_TRUE(compiled.ok) << compiled.error;
    s.start(make_route_script_handler(compiled, "/*"));

    {
        ClientRequest req;
        req.method = fiber::http::HttpMethod::Get;
        req.target = "/upper";
        req.host = "Example.COM.:8443";
        ClientResult result = s.request(std::move(req));
        EXPECT_EQ(result.status_code, 200) << result.body;
        EXPECT_TRUE(contains(result.body, "\"host\":\"example.com\"")) << result.body;
        EXPECT_TRUE(contains(result.body, "\"raw\":\"Example.COM.:8443\"")) << result.body;
    }

    {
        ClientRequest req;
        req.method = fiber::http::HttpMethod::Get;
        req.target = "/ipv6";
        req.host = "[2001:DB8::1]:8080";
        ClientResult result = s.request(std::move(req));
        EXPECT_EQ(result.status_code, 200) << result.body;
        EXPECT_TRUE(contains(result.body, "\"host\":\"[2001:db8::1]\"")) << result.body;
        EXPECT_TRUE(contains(result.body, "\"raw\":\"[2001:DB8::1]:8080\"")) << result.body;
    }

    {
        ClientRequest req;
        req.method = fiber::http::HttpMethod::Get;
        req.target = "/missing";
        req.host = std::nullopt;
        ClientResult result = s.request(std::move(req));
        EXPECT_EQ(result.status_code, 200) << result.body;
        EXPECT_TRUE(contains(result.body, "\"host\":\"\"")) << result.body;
        EXPECT_TRUE(contains(result.body, "\"raw\":null")) << result.body;
    }

    {
        ClientRequest req;
        req.method = fiber::http::HttpMethod::Get;
        req.target = "/invalid";
        req.host = "bad host:99999";
        ClientResult result = s.request(std::move(req));
        EXPECT_EQ(result.status_code, 200) << result.body;
        EXPECT_TRUE(contains(result.body, "\"host\":\"\"")) << result.body;
        EXPECT_TRUE(contains(result.body, "\"raw\":\"bad host:99999\"")) << result.body;
    }

    s.stop();
}

TEST(RouteVarTest, ReqHostZeroCopyForLowercaseAndCachesNormalizedCopy) {
    fiber::script::std_lib::StdLibrary library;
    fiber::http_script::ExchangeConstExtension exchange_extension;
    library.add_ext_ops(&exchange_extension, fiber::http_script::ExchangeConstExtension::ops());
    const auto *host_constant = library.resolve_constant("$req", "host");
    ASSERT_NE(host_constant, nullptr);

    ServerFixture s;
    s.start([host_constant](fiber::http::HttpExchange &exchange) -> Task<void> {
        fiber::script::GcHeap heap;
        fiber::http_script::ScriptExchangeCtx context{
                exchange, heap, fiber::http_script::ScriptConnectionInfo{.scheme = "http", .tls = false}};
        fiber::script::Library::HostCallFrame frame(heap, fiber::script::JsValue::make_undefined(), &context);

        auto first = host_constant->constant(host_constant->userdata, frame);
        auto second = host_constant->constant(host_constant->userdata, frame);
        EXPECT_TRUE(first.is_success());
        EXPECT_TRUE(second.is_success());
        if (!first.is_success() || !second.is_success()) {
            (void) co_await context.write_empty(500);
            co_return;
        }
        EXPECT_TRUE(fiber::script::js_value_is_borrowed_string(first.value()));
        EXPECT_TRUE(fiber::script::js_value_is_borrowed_string(second.value()));
        const fiber::script::NativeStr first_str = fiber::script::js_value_native_string(first.value());
        const fiber::script::NativeStr second_str = fiber::script::js_value_native_string(second.value());
        EXPECT_EQ(first_str.data, second_str.data);
        EXPECT_EQ(first_str.len, second_str.len);
        EXPECT_EQ(std::string_view(first_str.data, first_str.len), "example.com");

        EXPECT_NE(exchange.host_header(), nullptr);
        if (exchange.host_header() != nullptr) {
            if (exchange.uri().path == "/lower") {
                EXPECT_EQ(first_str.data, exchange.host_header()->value_view().data());
            } else {
                EXPECT_NE(first_str.data, exchange.host_header()->value_view().data());
            }
        }

        (void) co_await context.write_empty(204);
    });

    {
        ClientRequest req;
        req.method = fiber::http::HttpMethod::Get;
        req.target = "/lower";
        req.host = "example.com:8080";
        EXPECT_EQ(s.request(std::move(req)).status_code, 204);
    }

    {
        ClientRequest req;
        req.method = fiber::http::HttpMethod::Get;
        req.target = "/upper";
        req.host = "Example.COM:8080";
        EXPECT_EQ(s.request(std::move(req)).status_code, 204);
    }

    s.stop();
}

TEST(RouteVarTest, DynamicNamespacesAlwaysResolve) {
    // $query/$header/$cookie always compile (slot exists; value resolved at request time).
    auto compiled = compile_route_script(
            "resp.sendJson(200, {q: $query.a, h: $header.x_forwarded_for, c: $cookie.session});", {});
    EXPECT_TRUE(compiled.ok) << compiled.error;
}

TEST(RouteVarTest, ScriptsFromTwoPackagesShareOneContext) {
    // Scripts compiled against two independent packages — the mid-request config-reload
    // shape — resolve their constants against one ScriptExchangeCtx with no per-package
    // preparation. (The previous slot design aborted this with InvalidState.)
    ServerFixture s;
    auto first = compile_route_script("return $header.x_dup;", {});
    auto second = compile_route_script("return $header.only_in_second;", {});
    ASSERT_TRUE(first.ok) << first.error;
    ASSERT_TRUE(second.ok) << second.error;
    s.start([first, second](fiber::http::HttpExchange &exchange) -> Task<void> {
        fiber::script::GcHeap heap;
        fiber::http_script::ScriptExchangeCtx ctx{
                exchange, heap, fiber::http_script::ScriptConnectionInfo{.scheme = "http", .tls = false}};
        auto a = co_await first.script->exec_async(fiber::script::JsValue::make_undefined(), &ctx, heap);
        auto b = co_await second.script->exec_async(fiber::script::JsValue::make_undefined(), &ctx, heap);
        std::string_view a_view;
        std::string_view b_view;
        const bool ok =
                a.kind == fiber::script::ScriptResultKind::Value && b.kind == fiber::script::ScriptResultKind::Value &&
                fiber::script::std_lib::string_utf8_view(a.value(), a_view) &&
                fiber::script::std_lib::string_utf8_view(b.value(), b_view) && a_view == "one" && b_view == "two";
        fiber::http::HttpHeaders headers(exchange.pool());
        co_await exchange.send_header({
                .kind = fiber::http::OutgoingHeaderKind::Final,
                .status_code = ok ? 200 : 500,
                .headers = &headers,
                .body = fiber::http::HttpBodySpec::ContentLength(0),
                .connection_mode = fiber::http::ResponseConnectionMode::Auto,
                .end_stream = true,
        });
    });

    ClientRequest req;
    req.method = fiber::http::HttpMethod::Get;
    req.target = "/two-packages";
    req.headers = {{"X-Dup", "one"}, {"Only-In-Second", "two"}};
    ClientResult result = s.request(std::move(req));

    EXPECT_EQ(result.status_code, 200) << result.body;
    s.stop();
}

TEST(RouteVarTest, DuplicateKeysKeepPerTypeFirstLastSemantics) {
    ServerFixture s;
    auto compiled = compile_route_script("resp.sendJson(200, {h: $header.x_dup, q: $query.a, c: $cookie.k});", {});
    ASSERT_TRUE(compiled.ok) << compiled.error;
    s.start(make_route_script_handler(compiled, "/*"));

    ClientRequest req;
    req.method = fiber::http::HttpMethod::Get;
    req.target = "/?a=one&a=two";
    req.headers = {{"X-Dup", "first"}, {"X-Dup", "second"}, {"cookie", "k=first; k=second"}};
    ClientResult result = s.request(std::move(req));

    EXPECT_EQ(result.status_code, 200) << result.body;
    // Header: first occurrence wins; query: last occurrence wins; cookie: first wins.
    EXPECT_TRUE(contains(result.body, "\"h\":\"first\"")) << result.body;
    EXPECT_TRUE(contains(result.body, "\"q\":\"two\"")) << result.body;
    EXPECT_TRUE(contains(result.body, "\"c\":\"first\"")) << result.body;
    s.stop();
}

TEST(RouteVarTest, QueryDecodeRepairsMalformedUtf8) {
    ServerFixture s;
    auto compiled = compile_route_script(
            "let q = req.getQuery(); resp.sendJson(200, {ca: $query.a, cb: $query.b, oa: q.a, ob: q.b});", {});
    ASSERT_TRUE(compiled.ok) << compiled.error;
    s.start(make_route_script_handler(compiled, "/*"));

    ClientRequest req;
    req.method = fiber::http::HttpMethod::Get;
    req.target = "/?a=x%FFy&b=%E4%BD%A0";
    ClientResult result = s.request(std::move(req));

    EXPECT_EQ(result.status_code, 200) << result.body;
    // The constant channel and the query object decode through separate calls: both repair.
    EXPECT_TRUE(contains(result.body, "\"ca\":\"x\xef\xbf\xbdy\"")) << result.body;
    EXPECT_TRUE(contains(result.body, "\"oa\":\"x\xef\xbf\xbdy\"")) << result.body;
    EXPECT_TRUE(contains(result.body, "\"cb\":\"\xe4\xbd\xa0\"")) << result.body;
    EXPECT_TRUE(contains(result.body, "\"ob\":\"\xe4\xbd\xa0\"")) << result.body;
    s.stop();
}

TEST(RouteVarTest, MalformedQueryEscapeKeepsEarlierPairs) {
    ServerFixture s;
    auto compiled = compile_route_script(
            "let q = req.getQuery(); resp.sendJson(200, {ca: $query.a, cc: $query.c, oa: q.a, oc: q.c});", {});
    ASSERT_TRUE(compiled.ok) << compiled.error;
    s.start(make_route_script_handler(compiled, "/*"));

    ClientRequest req;
    req.method = fiber::http::HttpMethod::Get;
    req.target = "/?a=1&b=%ZZ&c=3";
    ClientResult result = s.request(std::move(req));

    EXPECT_EQ(result.status_code, 200) << result.body;
    EXPECT_TRUE(contains(result.body, "\"ca\":\"1\"")) << result.body;
    EXPECT_TRUE(contains(result.body, "\"oa\":\"1\"")) << result.body;
    EXPECT_TRUE(contains(result.body, "\"cc\":null")) << result.body;
    EXPECT_FALSE(contains(result.body, "\"oc\":\"3\"")) << result.body;
    s.stop();
}

TEST(RouteVarTest, RepeatedConstantReadsAreStable) {
    ServerFixture s;
    // The second read of $query.a hits the per-request memo; the value must not change.
    auto compiled =
            compile_route_script("resp.sendJson(200, {same: $query.a === $query.a, q1: $query.a, q2: $query.a});", {});
    ASSERT_TRUE(compiled.ok) << compiled.error;
    s.start(make_route_script_handler(compiled, "/*"));

    ClientRequest req;
    req.method = fiber::http::HttpMethod::Get;
    req.target = "/?a=1";
    ClientResult result = s.request(std::move(req));

    EXPECT_EQ(result.status_code, 200) << result.body;
    EXPECT_TRUE(contains(result.body, "\"same\":true")) << result.body;
    EXPECT_TRUE(contains(result.body, "\"q1\":\"1\"")) << result.body;
    EXPECT_TRUE(contains(result.body, "\"q2\":\"1\"")) << result.body;
    s.stop();
}

TEST(RouteVarTest, PathVarRebindInvalidatesMemoizedConstant) {
    // Route re-matching rebinds captures on one reused ctx: the second candidate's $path.id
    // must resolve against its own captures, not the first candidate's memoized value.
    ServerFixture s;
    auto compiled = compile_route_script("return $path.id;", {"id"});
    ASSERT_TRUE(compiled.ok) << compiled.error;
    s.start([compiled](fiber::http::HttpExchange &exchange) -> Task<void> {
        fiber::script::GcHeap heap;
        fiber::http_script::ScriptExchangeCtx ctx{
                exchange, heap, fiber::http_script::ScriptConnectionInfo{.scheme = "http", .tls = false}};
        const std::pair<std::string_view, std::string_view> first_vars[] = {{"id", "foo"}};
        const std::pair<std::string_view, std::string_view> second_vars[] = {{"id", "api"}};
        ctx.set_path_vars(first_vars);
        auto first = co_await compiled.script->exec_async(fiber::script::JsValue::make_undefined(), &ctx, heap);
        ctx.set_path_vars(second_vars);
        auto second = co_await compiled.script->exec_async(fiber::script::JsValue::make_undefined(), &ctx, heap);
        std::string_view first_view;
        std::string_view second_view;
        const bool ok = first.kind == fiber::script::ScriptResultKind::Value &&
                        second.kind == fiber::script::ScriptResultKind::Value &&
                        fiber::script::std_lib::string_utf8_view(first.value(), first_view) &&
                        fiber::script::std_lib::string_utf8_view(second.value(), second_view) && first_view == "foo" &&
                        second_view == "api";
        fiber::http::HttpHeaders headers(exchange.pool());
        co_await exchange.send_header({
                .kind = fiber::http::OutgoingHeaderKind::Final,
                .status_code = ok ? 200 : 500,
                .headers = &headers,
                .body = fiber::http::HttpBodySpec::ContentLength(0),
                .connection_mode = fiber::http::ResponseConnectionMode::Auto,
                .end_stream = true,
        });
    });

    ClientRequest req;
    req.method = fiber::http::HttpMethod::Get;
    req.target = "/candidates";
    ClientResult result = s.request(std::move(req));

    EXPECT_EQ(result.status_code, 200) << result.body;
    s.stop();
}

TEST(RouteVarTest, ContextNamespaceIsRejectedAtCompileTime) {
    // $context was never bound by any host; it is a compile error, not a silent null.
    auto compiled = compile_route_script("resp.sendJson(200, $context.cluster);", {});
    EXPECT_FALSE(compiled.ok);
    EXPECT_NE(compiled.error.find("constant not found"), std::string::npos) << compiled.error;
}

TEST(RouteVarTest, PathVarResolvesCapturedValue) {
    ServerFixture s;
    auto compiled = compile_route_script(
            "resp.sendJson(200, {id: $path.id, uri: $req.uri, method: $req.method, path: $req.path, q: $req.query});",
            {"id"});
    ASSERT_TRUE(compiled.ok) << compiled.error;
    s.start(make_route_script_handler(compiled, "/users/:id"));

    ClientRequest req;
    req.method = fiber::http::HttpMethod::Get;
    req.target = "/users/42?x=1";
    ClientResult result = s.request(std::move(req));

    EXPECT_EQ(result.status_code, 200) << result.body;
    EXPECT_TRUE(contains(result.body, "\"id\":\"42\"")) << result.body;
    EXPECT_TRUE(contains(result.body, "\"uri\":\"/users/42?x=1\"")) << result.body;
    EXPECT_TRUE(contains(result.body, "\"method\":\"GET\"")) << result.body;
    EXPECT_TRUE(contains(result.body, "\"path\":\"/users/42\"")) << result.body;
    EXPECT_TRUE(contains(result.body, "\"q\":\"x=1\"")) << result.body;
    s.stop();
}

TEST(RouteVarTest, QueryHeaderCookieVars) {
    ServerFixture s;
    auto compiled = compile_route_script(
            "resp.sendJson(200, {q: $query.a, h: $header.x_forwarded_for, c: $cookie.session});", {});
    ASSERT_TRUE(compiled.ok) << compiled.error;
    s.start(make_route_script_handler(compiled, "/*"));

    ClientRequest req;
    req.method = fiber::http::HttpMethod::Get;
    req.target = "/?a=hello";
    req.headers = {{"X-Forwarded-For", "1.2.3.4"}, {"cookie", "session=abc"}};
    ClientResult result = s.request(std::move(req));

    EXPECT_EQ(result.status_code, 200) << result.body;
    EXPECT_TRUE(contains(result.body, "\"q\":\"hello\"")) << result.body;
    EXPECT_TRUE(contains(result.body, "\"h\":\"1.2.3.4\"")) << result.body;
    EXPECT_TRUE(contains(result.body, "\"c\":\"abc\"")) << result.body;
    s.stop();
}

TEST(RouteVarTest, AbsentVarsResolveToNull) {
    ServerFixture s;
    // No query param "a", no X-Forwarded-For header, no session cookie, and $path.id on a
    // catch-all location (no capture) -> all null. ($path.id compiles because the route
    // extension is configured with {"id"}, but the request matches /* which captures
    // nothing, so the prepared path slot remains null rather than failing.) Mirrors Java NullNode.
    auto compiled = compile_route_script(
            "resp.sendJson(200, {p: $path.id, q: $query.a, h: $header.x_forwarded_for, c: $cookie.session});", {"id"});
    ASSERT_TRUE(compiled.ok) << compiled.error;
    s.start(make_route_script_handler(compiled, "/*"));

    ClientRequest req;
    req.method = fiber::http::HttpMethod::Get;
    req.target = "/";
    ClientResult result = s.request(std::move(req));

    EXPECT_EQ(result.status_code, 200) << result.body;
    EXPECT_TRUE(contains(result.body, "\"p\":null")) << result.body;
    EXPECT_TRUE(contains(result.body, "\"q\":null")) << result.body;
    EXPECT_TRUE(contains(result.body, "\"h\":null")) << result.body;
    EXPECT_TRUE(contains(result.body, "\"c\":null")) << result.body;
    s.stop();
}
