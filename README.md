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

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-en-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/architecture-en-light.svg">
  <img alt="Fiber Gateway Architecture" src="docs/assets/architecture-en-light.svg">
</picture>

---

## Benchmarks

End-to-end reverse proxy and programmable gateway measurements comparing [`apps/lite_nginx`](apps/lite_nginx/README.md) against **OpenResty 1.31.9.1** (Nginx 1.31.9 core + LuaJIT + OpenSSL 3.5.10 + `--with-http_v3_module`) under equal cgroup v2 CPU budgets (`WORKERS=2`, `CPUQuota=200%`, strict core pinning), `Release + LTO + Clang 22`, identical TLS 1.3 cipher (`TLS_AES_128_GCM_SHA256`), streaming `proxy_request_buffering off`, and independent third-party `h2load` (`nghttp2/1.69.0` with `ngtcp2 + nghttp3`). Measured on pure Linux kernel `lo` (`172.17.0.1`, bypassing WSL2 mirrored `loopback0`) with 0 failed requests and 0 UDP packet drops across all main-table cells (median of 3 AB/BA pairs).

### Reverse Proxy Across All Protocols (Tier 1, 2-Core Budget)

| Protocol | Workload | `lite_nginx` RPS (MiB/s) | OpenResty 1.31.9.1 RPS (MiB/s) | Ratio (L/OR) | CPU µs/req (L / OR) |
| --- | --- | ---: | ---: | ---: | ---: |
| **HTTP/1.1** (H1c) | GET 1 KiB | 61,524 *(64.8)* | **76,420** *(87.0)* | 0.81× *(known small-req gap)* | 32.2 / 25.9 |
| **HTTP/1.1** (H1c) | GET 64 KiB | **32,742** *(2,048.0)* | 15,869 *(994.4)* | **2.06×** | **60.3** / 124.4 |
| **HTTP/1.1** (H1c) | GET 1 MiB | **4,595** *(4,597.8)* | 1,245 *(1,249.3)* | **3.72×** | **428.7** / 1,602.8 |
| **HTTP/1.1** (H1c) | POST echo 1 MiB | **3,068** *(3,072.0)* | 964 *(963.7)* | **3.19×** | **644.5** / 2,060.4 |
| **HTTPS/1.1** (H1s) | GET 1 KiB | 59,737 *(64.8)* | **67,234** *(76.6)* | 0.89× | 32.9 / 29.7 |
| **HTTPS/1.1** (H1s) | GET 64 KiB | **31,658** *(1,986.6)* | 12,958 *(812.0)* | **2.47×** | **61.8** / 153.8 |
| **HTTPS/1.1** (H1s) | GET 1 MiB | **3,977** *(3,973.1)* | 897 *(896.9)* | **4.43×** | **494.7** / 2,212.1 |
| **HTTPS/1.1** (H1s) | POST echo 1 MiB | **2,129** *(2,129.9)* | 698 *(698.3)* | **3.05×** | **931.2** / 2,835.3 |
| **HTTP/2** (TLS 1.3) | GET 1 KiB | **123,445** *(129.2)* | 85,351 *(90.8)* | **1.46×** | **15.8** / 23.4 |
| **HTTP/2** (TLS 1.3) | GET 64 KiB | **29,170** *(1,822.7)* | 12,772 *(801.1)* | **2.30×** | **67.9** / 156.0 |
| **HTTP/2** (TLS 1.3) | GET 1 MiB | **3,193** *(3,194.9)* | 917 *(918.8)* | **3.47×** | **617.9** / 2,170.8 |
| **HTTP/2** (TLS 1.3) | POST echo 1 MiB | **1,384** *(1,382.4)* | 637 *(634.5)* | **2.17×** | **1,432.8** / 3,131.1 |
| **HTTP/3** (QUIC, 0 drop) | GET 1 KiB | **73,563** *(75.6)* | 40,380 *(42.4)* | **1.82×** | **26.0** / 48.7 |
| **HTTP/3** (QUIC, 0 drop) | GET 64 KiB | **26,297** *(1,648.6)* | 18,978 *(1,187.8)* | **1.39×** | **74.1** / 102.9 |
| **HTTP/3** (QUIC, 0 drop) | GET 1 MiB | **2,486** *(2,488.3)* | 2,240 *(2,242.6)* | **1.11×** | **784.6** / 877.0 |
| **HTTP/3** (QUIC, 0 drop) | POST echo 1 KiB | **55,523** *(57.0)* | 39,009 *(41.0)* | **1.44×** | **35.4** / 50.3 |

### Programmable Gateway Scripts (Tier 4: Fiber Script VM vs OpenResty LuaJIT)

| Protocol | Scenario | `lite_nginx` RPS | OpenResty LuaJIT RPS | Ratio (L/OR) | RSS Peak (L / OR) |
| --- | --- | ---: | ---: | ---: | ---: |
| **H1c** | Local 256 B JSON (`s1_local_json`) | **145,899** | 129,075 | **1.10×** | **7.4** / 13.9 MiB |
| **H2** | Local 256 B JSON (`s1_local_json`) | **346,698** | 158,536 | **2.19×** | 14.6 / 13.8 MiB |
| **H2** | 5-Rule Check + SHA-256 Sign + Proxy (`s3`) | **80,816** | 64,711 | **1.23×** | **14.4** / 18.8 MiB |
| **H3** | Local 256 B JSON (`s1_local_json`) | **239,161** | 154,406 | **1.54×** | **8.4** / 16.2 MiB |
| **H3** | 5-Rule Check + SHA-256 Sign + Proxy (`s3`) | **58,068** | 33,553 | **1.73×** | **8.5** / 16.9 MiB |

- **Open-Loop Tail Latency (Tier 2, fixed RPS)**: At 70–85% of common capacity, `lite_nginx` achieves **4×–23× lower P99** with 45%–63% less CPU on 64 KiB workloads (e.g., `H2 GET 64 KiB @ 70%`: `0.61 ms` vs `2.68 ms`; `H2 POST echo 64 KiB @ 70%`: `0.94 ms` vs `20.61 ms`; `H1s POST echo 64 KiB @ 85%`: `0.77 ms` vs `17.98 ms`).
- **Full 1-RTT Handshakes (Tier 3, resumption disabled)**: `lite_nginx` uses **11%–15% less CPU per handshake** across H1s (`609` vs `715 µs`), H2 (`683` vs `766 µs`), and H3 (`877` vs `1,004 µs`, p99 `7.59` vs `11.66 ms`).
- **Crypto-Parity Ablation (Tier 5, A1)**: Linking OpenResty against the exact same Release BoringSSL still leaves `lite_nginx` ahead by **2.01×** (`H2 GET 64 KiB`), **2.79×** (`H2 GET 1 MiB`), and **1.29×** (`H3 GET 64 KiB`), with `H3 GET 1 MiB` converging to `0.95×`.

> [!NOTE]
> Full 56-cell matrix (`0 B`–`4 MiB`), open-loop latency curves, ablations, single-host WSL2 caveats (including H3 bulk POST under `rmem_max=208 KiB` and the H1c `<= 4 KiB` small-request gap), and reproducible scripts are published in [feature/openresty_benchmark_report_20261206.md](feature/openresty_benchmark_report_20261206.md), [feature/openresty_h1_h2_h3_benchmark_plan.md](feature/openresty_h1_h2_h3_benchmark_plan.md), and [`scripts/benchmark/openresty/`](scripts/benchmark/openresty/). Earlier native Linux comparisons against Nginx 1.31.1 & OpenResty 1.25.3.2 remain archived in [feature/all_benchmark_8.md](feature/all_benchmark_8.md).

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
- [Full-protocol benchmark report vs OpenResty 1.31.9.1 (2026-12)](feature/openresty_benchmark_report_20261206.md) · [Benchmark plan](feature/openresty_h1_h2_h3_benchmark_plan.md) · [Prior benchmark report (#8)](feature/all_benchmark_8.md)
- Design notes: [Regex engine](feature/regex.md) · [QUIC client](feature/quic_client.md) · [QUIC v2 & version negotiation](feature/quic_v2.md) · [HTTP/3 client](feature/http3_client.md) · [Nacos ConfigService](feature/nacos_config_service.md) · [Nacos NamingService](feature/nacos_naming_service.md) · [Prometheus metrics](feature/prometheus_cpp_metrics_design.md)

## Project Status

Fiber Gateway is under active development. Core protocols and runtime modules are backed by a broad test, differential, interop, and fuzzing suite, while public APIs and application contracts may continue to evolve. Issues, benchmarks, and PRs are welcome.

## License

Licensed under the [MIT License](LICENSE).
