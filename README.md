# Fiber Gateway

[![CI](https://github.com/fiber-net-gateway/fiber-gateway-cpp/actions/workflows/ci.yml/badge.svg)](https://github.com/fiber-net-gateway/fiber-gateway-cpp/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![C++23](https://img.shields.io/badge/C%2B%2B-23-00599C.svg)](CMakeLists.txt)
[![Platform: Linux](https://img.shields.io/badge/Platform-Linux%20epoll-informational.svg)](#requirements)

English | [简体中文](README.zh-CN.md)

**A performance-first, batteries-included C++23 coroutine framework for gateways, reverse proxies, and asynchronous network services.**

Fiber Gateway implements its full data plane in-tree — from Linux `epoll` and C++23 coroutines up through TLS 1.2/1.3, QUIC v1/v2 (RFC 9368/9369), HTTP/1.1–3, a linear-time RE2-derived regex engine, streaming gzip, and a coroutine-native bytecode scripting VM — using BoringSSL `crypto` as its sole core cryptographic primitive dependency.

[Architecture](#architecture) · [Benchmarks](#benchmarks) · [Code at a Glance](#code-at-a-glance) · [Try in Docker](#try-it-in-60-seconds-docker) · [Quick Start](#quick-start) · [Scripting Engine](#purpose-built-scripting-engine) · [Documentation](#documentation)

---

## Why Fiber Gateway?

- **Full-Stack In-Tree Protocols**: TLS 1.2/1.3 client/server engines (linking BoringSSL `crypto` only; protocol state machine lives in Fiber), QUIC v1 & v2 (RFC 9369) with compatible version negotiation (RFC 9368), loss recovery, congestion control, pacing, and UDP GSO, plus HTTP/1.1, HTTP/2, HTTP/3, HPACK/QPACK, WebSocket proxying (HTTP/1 Upgrade & HTTP/2/3 Extended CONNECT), DNS resolution/caching, and Happy Eyeballs.
- **Zero-Exception C++23 Runtime**: Multi-loop Linux `epoll`, lazy `Task<T>` coroutines, explicit `std::expected`-based error handling (`IoResult<T>`), `IoBuf` zero-copy buffer chains, and coroutine-aware synchronization primitives (mutex, RWLock, signal, timeout, wait group, versioned watch).
- **Coroutine-Native Scripting VM**: A purpose-built JS-like bytecode engine with compile-time validation, request-scoped `GcHeap`, and direct `fiber::async::Task` suspension — enabling dynamic routing and traffic policies without embedding V8/LuaJIT or writing `Promise`/`await`.
- **Gateway Primitives & Production Modules**: Linear-time regex engine ported from RE2 (multi-pattern sets, Aho-Corasick literal sets, bounded work), streaming gzip, JSON codecs, structured logging, plus `lite_nginx`, `fiber::nacos`, `fiber::cat`, `fiber::prometheus`, and the companion [AI Gateway](https://github.com/fiber-net-gateway/ai-gateway).
- **Evidence-Driven Quality**: 2,700+ CTest cases, differential BoringSSL/zlib test oracles, OpenSSL/ngtcp2/curl interoperability testing, libFuzzer harnesses (`fuzz/`), and zero-warning `clang-tidy` enforcement.

---

## Architecture

```mermaid
flowchart TB
    subgraph Apps["Applications & Reusable Modules (apps/)"]
        LN["lite_nginx (HTTP/1.1 + H2 + H3 Reverse Proxy)"]
        NACOS["fiber::nacos (gRPC Config & Naming)"]
        CAT["fiber::cat (CAT 3.0 Client)"]
        PROM["fiber::prometheus (Loop-Sharded Metrics)"]
        GZIPW["fiber::http_compression (Gzip Writer)"]
    end

    subgraph Policy["Policy & Gateway Primitives"]
        SCRIPT["JS-like Bytecode VM & Request-Scoped GC (script/ + http_script/)"]
        REGEX["Linear-Time Regex Engine (regex/)"]
        GZIP["Streaming Gzip & JSON & Log (compression/ + common/ + log/)"]
    end

    subgraph Proto["Protocol Stack (fiber_lib)"]
        HTTP["HTTP/1.1 · HTTP/2 · HTTP/3 · Pools · WebSocket (http/)"]
        QUIC["QUIC v1 & v2 · RFC 9368/9369 · Pacing · UDP GSO (quic/)"]
        TLS["TLS 1.2 / 1.3 Engine (tls/) + BoringSSL crypto"]
        DNS["DNS Resolver & Cache · Happy Eyeballs (dns/ + net/)"]
    end

    subgraph Core["Async Runtime (fiber_lib)"]
        ASYNC["C++23 Coroutines · Task · Mutex · WaitGroup · Watch (async/)"]
        EVENT["Multi-Loop Linux epoll · Timers · IoBuf Zero-Copy (event/ + common/mem/)"]
    end

    Apps --> Policy
    Apps --> Proto
    Policy --> Proto
    HTTP --> QUIC
    HTTP --> TLS
    QUIC --> TLS
    Proto --> DNS
    DNS --> Core
    ASYNC --> EVENT
```

---

## Benchmarks

End-to-end reverse proxy measurements comparing [`apps/lite_nginx`](apps/lite_nginx/README.md) against **Nginx 1.31.1 (QUIC)** and **OpenResty 1.25.3.2** on the same 16 vCPU / 32 GiB Ubuntu Linux host with identical core pinning (`backend 0-3`, `proxy 4-9`, `loadgen 10-15`), `Release + LTO + Clang 20 + libc++`, and zero failed requests or UDP packet drops across all runs.

### HTTP/2 Reverse Proxy (TLS 1.3, `h2load -t6 -c32 -m16 -D20s`)

| Workload | `lite_nginx` RPS | Nginx RPS | OpenResty RPS | vs Nginx | vs OpenResty |
| --- | ---: | ---: | ---: | ---: | ---: |
| GET 1 KiB | **200,725** | 116,829 | 134,317 | **1.72×** | **1.49×** |
| GET 64 KiB | **24,596** | 11,765 | 8,745 | **2.09×** | **2.81×** |
| GET 1 MiB | **2,048** | 831 | 591 | **2.46×** | **3.47×** |
| POST echo 1 MiB | **1,006** | 383 | 279 | **2.63×** | **3.60×** |

### HTTP/3 Reverse Proxy (QUIC, per-worker normalized RPS, 0 drops)

| Workload | `lite_nginx` RPS/worker | Nginx RPS/worker | vs Nginx |
| --- | ---: | ---: | ---: |
| GET 1 KiB | **38,734** | 26,915 | **1.44×** |
| GET 64 KiB | **6,930** | 3,068 | **2.26×** |
| GET 1 MiB | **516** | 210 | **2.46×** |
| POST echo 1 MiB | **265** | 94 | **2.82×** |

### HTTP/1.1 Reverse Proxy (Plaintext, `wrk -t6 -c256 -d20s`)

| Workload | `lite_nginx` RPS | Nginx RPS | OpenResty RPS | vs Nginx |
| --- | ---: | ---: | ---: | ---: |
| GET 1 KiB | 155,129 | **237,373** | **237,814** | 0.65× *(known small-request gap)* |
| GET 64 KiB | 81,519 | **96,752** | **96,855** | 0.84× |
| GET 1 MiB | 10,136 | 10,184 | 10,065 | 1.00× *(bandwidth-bound)* |
| POST echo 1 MiB | **6,187** | 2,233 | 2,253 | **2.77×** |

> [!NOTE]
> Full methodology, latency distributions, single-host caveats (including why HTTP/1.1 1 KiB currently trails Nginx and why HTTP/3 is normalized per active worker), and reproducible scripts are published in [feature/all_benchmark_8.md](feature/all_benchmark_8.md) and [`scripts/benchmark/all/`](scripts/benchmark/all/).

---

## Code at a Glance

### C++23 Coroutine HTTP Server (`fiber_lib`)

```cpp
#include <cstdint>

#include <fiber/async/Spawn.h>
#include <fiber/async/Task.h>
#include <fiber/event/EventLoop.h>
#include <fiber/http/Server.h>
#include <fiber/http/endpoint/Http1Endpoint.h>
#include <fiber/net/SocketAddress.h>

fiber::async::Task<void> handle_request(fiber::http::HttpExchange &exchange) {
    static constexpr char kBody[] = "hello from fiber\n";
    fiber::http::HttpHeaders headers(exchange.pool());
    headers.set("Content-Type", "text/plain");

    auto res = co_await exchange.send_header({
        .kind = fiber::http::OutgoingHeaderKind::Final,
        .status_code = 200,
        .headers = &headers,
        .body = fiber::http::HttpBodySpec::ContentLength(sizeof(kBody) - 1),
        .connection_mode = fiber::http::ResponseConnectionMode::Auto,
        .end_stream = false,
    });
    if (res) {
        co_await exchange.write_all(
            reinterpret_cast<const uint8_t *>(kBody), sizeof(kBody) - 1, true);
    }
}

int main() {
    fiber::event::EventLoop loop;
    fiber::http::Server server(loop, handle_request);
    fiber::http::Http1Endpoint::Options opts{};
    opts.address = fiber::net::SocketAddress::any_v4(8080);
    server.add_endpoint<fiber::http::Http1Endpoint>(opts);
    if (!server.start()) return 1;

    fiber::async::spawn(loop, [&]() -> fiber::async::DetachedTask {
        co_await server.serve();
    });
    loop.run();
}
```

### Coroutine-Native Gateway Policy Script (`lite_nginx`)

```javascript
directive backend = http "@api";

if ($header.x_canary == "1") {
    // Suspends directly on fiber::async::Task — no Promise or await needed
    return backend.proxyPass({
        headers: {"X-Route": "canary"}
    });
}

resp.sendJson(200, {status: "ready", path: $req.path});
```

---

## Try It in 60 Seconds (Docker)

Run `lite_nginx` with HTTP/1.1 (`:8080`), HTTP/2 + HTTP/3 (`:8443` TCP/UDP), gzip, and live script routes without installing CMake 4.1 or C++23 toolchains locally:

```bash
docker build -t fiber-lite-nginx .
docker run --rm -p 8080:8080 -p 8443:8443/tcp -p 8443:8443/udp fiber-lite-nginx
```

In another terminal:

```bash
# HTTP/1.1 script endpoint
curl http://localhost:8080/health

# Route path-parameter & query/header binding over TLS + HTTP/2
curl -k --http2 "https://localhost:8443/api/42?src=docker" -H "X-Forwarded-For: 1.2.3.4"

# Async JSON body echo script
curl -X POST http://localhost:8080/echo -H "Content-Type: application/json" -d '{"hello":"fiber"}'

# HTTP/3 (requires a curl build with HTTP/3 support)
curl -k --http3-only https://localhost:8443/health
```

---

## Quick Start

### Requirements

- **Linux** (current event backend is based on `epoll`).
- **CMake 4.1+** (e.g. via `pip install "cmake>=4.1"` or Kitware releases).
- **GCC 13+** or **Clang 17+** with C++23 standard library support including `std::expected`.
- Network access on the first configure unless dependency sources are pre-cached under `temp/_deps` or `FIBER_DEPS_DIR`.

CMake prefers a suitable Clang toolchain, then GCC, when no compiler is specified explicitly. `fiber_lib` links BoringSSL `crypto` only; BoringSSL `ssl` is used exclusively by test peers. `protobuf-lite`/`protoc` are fetched only when `FIBER_BUILD_NACOS=ON`.

### Build and Test

```bash
cmake -S . -B build -G Ninja
cmake --build build
ctest --test-dir build --output-on-failure --parallel "$(nproc)"
```

Release build with jemalloc:

```bash
cmake -S . -B build-release -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DFIBER_USE_JEMALLOC=ON
cmake --build build-release
ctest --test-dir build-release --output-on-failure
```

Default build outputs include:

```text
build/fiber_tests
build/example/http1_echo
build/example/https_echo
build/example/dns_dig
build/example/http3_benchmark_server
build/example/http3_benchmark_client
build/apps/lite_nginx
```

Run an example or validate a proxy config:

```bash
./build/example/http1_echo 8080
./build/example/dns_dig example.com
./build/apps/lite_nginx --check-config --config apps/lite_nginx/conf/docker.conf
```

See [example/README.md](example/README.md) for all single-file examples and benchmark tools.

<details>
<summary><strong>Build Options & Offline / Mirror Overrides</strong></summary>

| Option | Default | Purpose |
| --- | --- | --- |
| `FIBER_BUILD_EXAMPLES` | `ON` | Build programs under `example/`. |
| `FIBER_BUILD_TESTS` | `ON` | Build core and application tests when GoogleTest is available. |
| `FIBER_BUILD_APPS` | `ON` | Build runnable applications discovered under `apps/`. |
| `FIBER_BUILD_NACOS` | initial value of `FIBER_BUILD_APPS` | Build the reusable `fiber::nacos` component. |
| `FIBER_BUILD_CAT` | initial value of `FIBER_BUILD_APPS` | Build the reusable `fiber::cat` component. |
| `FIBER_BUILD_PROMETHEUS` | initial value of `FIBER_BUILD_APPS` | Build the reusable `fiber::prometheus` component. |
| `FIBER_BUILD_HTTP_COMPRESSION` | initial value of `FIBER_BUILD_APPS` | Build `fiber::http_compression`; required by `lite_nginx`. |
| `FIBER_BUILD_FUZZERS` | `OFF` | Build TLS, QUIC, and regex libFuzzer harnesses with Clang, ASan and UBSan; disables LTO. |
| `FIBER_BUILD_CAT_DEMO` | `OFF` | Build the CAT demo program. |
| `FIBER_BUILD_PROMETHEUS_BENCHMARK` | `OFF` | Build the Prometheus record-path benchmark. |
| `FIBER_FETCH_DEPS` | `ON` | Allow fetching missing optional dependencies such as GoogleTest and jemalloc. |
| `FIBER_USE_JEMALLOC` | `OFF` | Link final executables against jemalloc. |
| `FIBER_ENABLE_LTO` | `ON` | Enable IPO/LTO when supported. |
| `FIBER_ALLOW_GCC_LTO` | `OFF` | Opt in to GCC LTO, which is disabled by default for stability. |
| `FIBER_ENABLE_UDP_GSO` | `ON` | Compile Linux UDP GSO support when system headers provide it. |
| `FIBER_FORCE_TIMERFD_POLLER` | `OFF` | Force the timerfd-based poll timeout path instead of `epoll_pwait2`. |
| `FIBER_ENABLE_BENCHMARK_TRACE` | `OFF` | Enable benchmark-only hot-path trace counters. |
| `FIBER_USE_LIBCXX` | `OFF` | Use libc++ with Clang. |
| `FIBER_STATIC_LIBCXX` | `ON` | Statically link libc++ runtimes when `FIBER_USE_LIBCXX=ON`. |

`FIBER_FETCH_DEPS=OFF` disables fallback downloads for GoogleTest and jemalloc; it does not disable BoringSSL or protobuf population when enabled. Use `FIBER_DEPS_DIR` to point to a pre-populated source cache. Gzip is implemented in-tree under `src/compression/`; core tests compile the checked-in zlib 1.3.2 reference for differential checks without a system zlib dependency.

All downloaded archives are SHA-256 verified and can be redirected to internal mirrors:

| Dependency | URL variable | SHA-256 variable |
| --- | --- | --- |
| BoringSSL | `FIBER_BORINGSSL_URL` | `FIBER_BORINGSSL_SHA256` |
| protobuf | `FIBER_PROTOBUF_URL` | `FIBER_PROTOBUF_SHA256` |
| GoogleTest | `FIBER_GOOGLETEST_URL` | `FIBER_GOOGLETEST_SHA256` |
| jemalloc | `FIBER_JEMALLOC_URL` | `FIBER_JEMALLOC_SHA256` |

```cmake
set(FIBER_PROTOBUF_URL "https://mirror.example/protobuf-v21.12.tar.gz" CACHE STRING "" FORCE)
set(FIBER_PROTOBUF_SHA256 "<mirror-archive-sha256>" CACHE STRING "" FORCE)
FetchContent_MakeAvailable(fiber_gateway_cpp)
```

</details>

---

## Purpose-Built Scripting Engine

Static configuration is ideal for listeners and upstreams, while C++ keeps the data plane fast — but turning every canary rule, header rewrite, or multi-step upstream policy into a C++ rebuild slows iteration. Fiber's scripting engine bridges that gap inside the same gateway process.

- **Compile-time safety**: Scripts compile at config load; unknown host functions, arity mismatches, uncaptured `$path.*` variables, and invalid directives fail before serving traffic.
- **Request-local ownership**: Read-only bytecode is shared across requests while runtime values live in a request-scoped `GcHeap` — no global stop-the-world GC pauses.
- **Direct coroutine integration**: Async host calls compile to dedicated opcodes that suspend directly on `fiber::async::Task` and resume transparently, avoiding a second event loop or V8/LuaJIT bridge.
- **Explicit capability surface**: Host functions are explicitly registered via `Library`. Note that this minimizes exposed machinery rather than acting as a security sandbox; hosts should still enforce body size, heap, and timeout limits.

See the [script module guide](docs/script-guide.md) ([简体中文](docs/script-guide.zh-CN.md)) for the full language, standard library, HTTP API, and C++ embedding contract.

---

## Applications and Reusable Modules

Consume `fiber_lib` or optional reusable components cleanly via `FetchContent`:

```cmake
include(FetchContent)

FetchContent_Declare(
    fiber_gateway_cpp
    GIT_REPOSITORY https://github.com/fiber-net-gateway/fiber-gateway-cpp.git
    GIT_TAG <pinned-revision>)
set(FIBER_BUILD_APPS OFF CACHE BOOL "" FORCE)
set(FIBER_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(FIBER_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(FIBER_BUILD_NACOS ON CACHE BOOL "" FORCE)
set(FIBER_BUILD_CAT ON CACHE BOOL "" FORCE)
set(FIBER_BUILD_PROMETHEUS ON CACHE BOOL "" FORCE)
FetchContent_MakeAvailable(fiber_gateway_cpp)

target_link_libraries(my_gateway PRIVATE
    fiber::nacos
    fiber::cat
    fiber::prometheus)
```

Link `fiber_lib` directly for the core runtime and protocol stack, and enable `FIBER_BUILD_HTTP_COMPRESSION` + `fiber::http_compression` for `<fiber/http/GzipResponseWriter.h>`.

| Module / App | Description |
| --- | --- |
| [AI Gateway](https://github.com/fiber-net-gateway/ai-gateway) | Companion LLM gateway built on Fiber (authoritative home of `ai-server`; see [migration note](apps/ai-server/README.md)). |
| [`apps/lite_nginx`](apps/lite_nginx/README.md) | Lightweight reverse proxy with nginx-style config, HTTP/1.1 + HTTP/2 + HTTP/3, TLS, WebSocket tunnelling, gzip, and embedded scripting. |
| [`apps/nacos`](apps/nacos/README.md) | `fiber::nacos` client library with Nacos 2.x gRPC transport, authentication, ConfigService, NamingService, subscriptions, and state replay. |
| [`apps/cat`](apps/cat/README.md) | `fiber::cat` native CAT 3.0 client library. |
| [`apps/prometheus`](apps/prometheus/README.md) | `fiber::prometheus` fixed-schema metrics library with EventLoop-owned shards and Prometheus text exposition. |

See [apps/README.md](apps/README.md) for module layout and CMake conventions.

---

## Repository Layout

```text
.
├── include/fiber # Public fiber_lib headers (<fiber/...>)
├── src/          # Core fiber_lib implementations (event, async, net, tls, quic, http, dns, regex, compression, script, log, common)
├── example/      # Runnable single-file examples and benchmark helpers
├── apps/         # Applications (lite_nginx) and optional reusable libraries (nacos, cat, prometheus)
├── tests/        # Core GoogleTest suite (2,700+ CTest cases)
├── fuzz/         # TLS, QUIC, and regex libFuzzer harnesses and corpora
├── docs/         # Stable module documentation
├── feature/      # Design notes, audits, and benchmark reports
├── cmake/        # Toolchain, dependency, and target helpers
└── scripts/      # Build, interoperability, and benchmark tooling
```

## Documentation

- [Examples](example/README.md) · [Applications](apps/README.md)
- [Script module guide](docs/script-guide.md) ([简体中文](docs/script-guide.zh-CN.md)) · [Script ABI](docs/script-function-signature-abi.md)
- [HTTP/1 connection pool](docs/http1-connection-pool.md) · [HTTP/2 connection pool](docs/http2-connection-pool.md)
- [Happy Eyeballs TCP connector](docs/happy-eyeballs-connector.md) · [TLS client certificate identity](docs/tls-client-identity.md)
- [TLS, QUIC, and regex fuzzing](fuzz/README.md) · [OpenSSL interoperability matrix](scripts/interop/openssl_matrix.sh)
- [Full-protocol benchmark report (#8)](feature/all_benchmark_8.md)
- Design notes: [Regex engine](feature/regex.md) · [QUIC client](feature/quic_client.md) · [QUIC v2 & version negotiation](feature/quic_v2.md) · [HTTP/3 client](feature/http3_client.md) · [Nacos ConfigService](feature/nacos_config_service.md) · [Nacos NamingService](feature/nacos_naming_service.md) · [Prometheus metrics](feature/prometheus_cpp_metrics_design.md)

## Project Status

Fiber Gateway is under active development. Core protocols and runtime modules are backed by a broad test, differential, interop, and fuzzing suite, while public APIs and application contracts may continue to evolve. Issues, benchmarks, and PRs are welcome.

## License

Licensed under the [MIT License](LICENSE).
