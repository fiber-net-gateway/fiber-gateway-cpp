# Fiber Gateway

[![CI](https://github.com/fiber-net-gateway/fiber-gateway-cpp/actions/workflows/ci.yml/badge.svg)](https://github.com/fiber-net-gateway/fiber-gateway-cpp/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![C++23](https://img.shields.io/badge/C%2B%2B-23-00599C.svg)](CMakeLists.txt)
[![Platform: Linux](https://img.shields.io/badge/Platform-Linux%20epoll-informational.svg)](#环境要求)

[English](README.md) | 简体中文

**一个性能优先、全栈自研的 C++23 协程网关与异步网络框架。**

Fiber Gateway 在仓库内自研了从底层到应用层的完整数据面：Linux `epoll` 与 C++23 协程调度、TLS 1.2/1.3、QUIC v1/v2（RFC 9368/9369）、HTTP/1.1–3、线性时间正则引擎（移植自 RE2）、流式 gzip 以及原生挂起协程的类 JS 字节码脚本虚拟机——核心库仅依赖 BoringSSL `crypto` 作为密码原语。

[架构总览](#架构总览) · [性能基准](#性能基准) · [代码速览](#代码速览) · [60 秒 Docker 体验](#60-秒体验docker) · [源码构建](#快速开始) · [网关脚本引擎](#面向网关定制的脚本引擎) · [文档入口](#文档入口)

---

## 为什么选择 Fiber Gateway？

- **全栈自研协议实现**：内置 TLS 1.2/1.3 客户端与服务端引擎（仅链接 BoringSSL `crypto`，协议状态机完全在 Fiber 内实现）；内置 QUIC v1/v2（RFC 9369）与兼容版本协商（RFC 9368）、丢包恢复、拥塞控制、发送 pacing 与 UDP GSO；完整支持 HTTP/1.1、HTTP/2、HTTP/3、HPACK/QPACK、WebSocket 代理（HTTP/1 Upgrade 与 HTTP/2/3 Extended CONNECT）、DNS 缓存与 Happy Eyeballs。
- **零异常 C++23 协程运行时**：多 EventLoop `epoll` 调度、惰性 `Task<T>` 协程、全库统一的 `std::expected` 错误模型（`IoResult<T>`）、`IoBuf` 零拷贝缓冲链，以及协程感知的互斥锁、读写锁、信号、超时、WaitGroup 和版本化 Watch。
- **协程原生脚本引擎**：面向网关策略定制的类 JS 字节码 VM，配置加载期编译校验、请求级独占 `GcHeap`、异步宿主调用直接挂起 `fiber::async::Task`——无需嵌入 V8/LuaJIT，也无需手写 `Promise`/`await`。
- **开箱即用的网关能力与组件**：无外部依赖的线性时间 RE2 正则引擎（多模式匹配 + Aho-Corasick 字面量集合 + 有界工作量控制）、流式 gzip、JSON 编解码、结构化日志，以及 `lite_nginx`、`fiber::nacos`、`fiber::cat`、`fiber::prometheus` 与配套的 [AI Gateway](https://github.com/fiber-net-gateway/ai-gateway)。
- **实证驱动的工程质量**：2,700+ CTest 测试用例、BoringSSL/zlib 差分验证、OpenSSL/ngtcp2/curl 互操作测试、TLS/QUIC/正则 libFuzzer 语料与零告警 `clang-tidy` 约束。

---

## 架构总览

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-zh-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/architecture-zh-light.svg">
  <img alt="Fiber Gateway 架构总览" src="docs/assets/architecture-zh-light.svg">
</picture>

---

## 性能基准

端到端反向代理与可编程网关基准测试对比 [`apps/lite_nginx`](apps/lite_nginx/README.md) 与 **OpenResty 1.31.9.1**（Nginx 1.31.9 核心 + LuaJIT + OpenSSL 3.5.10 + `--with-http_v3_module`）：同等 cgroup v2 CPU 配额（`WORKERS=2`、`CPUQuota=200%`、严格绑核）、`Release + LTO + Clang 22`、一致 TLS 1.3 套件（`TLS_AES_128_GCM_SHA256`）、流式 `proxy_request_buffering off`，主压测客户端为第三方独立 `h2load`（`nghttp2/1.69.0`，含 `ngtcp2 + nghttp3`）。在纯 Linux 内核 `lo`（`172.17.0.1`，规避 WSL2 mirrored `loopback0` 劫持）下实测，主表所有格均为 0 失败请求、0 UDP 丢包（3 对 AB/BA 中位数）。

### 全协议反向代理吞吐对比（Tier 1，双核预算）

| 协议 | 场景 | `lite_nginx` RPS (MiB/s) | OpenResty 1.31.9.1 RPS (MiB/s) | 比值 (L/OR) | CPU µs/req (L / OR) |
| --- | --- | ---: | ---: | ---: | ---: |
| **HTTP/1.1** (H1c) | GET 1 KiB | 61,524 *(64.8)* | **76,420** *(87.0)* | 0.81× *（已知小包开销待优化）* | 32.2 / 25.9 |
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
| **HTTP/3** (QUIC, 0 丢包) | GET 1 KiB | **73,563** *(75.6)* | 40,380 *(42.4)* | **1.82×** | **26.0** / 48.7 |
| **HTTP/3** (QUIC, 0 丢包) | GET 64 KiB | **26,297** *(1,648.6)* | 18,978 *(1,187.8)* | **1.39×** | **74.1** / 102.9 |
| **HTTP/3** (QUIC, 0 丢包) | GET 1 MiB | **2,486** *(2,488.3)* | 2,240 *(2,242.6)* | **1.11×** | **784.6** / 877.0 |
| **HTTP/3** (QUIC, 0 丢包) | POST echo 1 KiB | **55,523** *(57.0)* | 39,009 *(41.0)* | **1.44×** | **35.4** / 50.3 |

### 可编程网关脚本路径（Tier 4：Fiber 协程脚本 VM vs OpenResty LuaJIT）

| 协议 | 场景 | `lite_nginx` RPS | OpenResty LuaJIT RPS | 比值 (L/OR) | RSS 峰值 (L / OR) |
| --- | --- | ---: | ---: | ---: | ---: |
| **H1c** | 本地 256 B JSON（`s1_local_json`） | **145,899** | 129,075 | **1.10×** | **7.4** / 13.9 MiB |
| **H2** | 本地 256 B JSON（`s1_local_json`） | **346,698** | 158,536 | **2.19×** | 14.6 / 13.8 MiB |
| **H2** | 5 规则检测 + SHA-256 签名 + 反代（`s3`） | **80,816** | 64,711 | **1.23×** | **14.4** / 18.8 MiB |
| **H3** | 本地 256 B JSON（`s1_local_json`） | **239,161** | 154,406 | **1.54×** | **8.4** / 16.2 MiB |
| **H3** | 5 规则检测 + SHA-256 签名 + 反代（`s3`） | **58,068** | 33,553 | **1.73×** | **8.5** / 16.9 MiB |

- **固定速率开环尾延迟（Tier 2）**：在相同 70%–85% 固定到达速率下，`lite_nginx` 在 64 KiB 场景实现 **4×–23× 更低 P99** 且 CPU 省 45%–63%（如 `H2 GET 64 KiB @ 70%`：`0.61 ms` vs `2.68 ms`；`H2 POST echo 64 KiB @ 70%`：`0.94 ms` vs `20.61 ms`；`H1s POST echo 64 KiB @ 85%`：`0.77 ms` vs `17.98 ms`）。
- **完整 1-RTT 握手（Tier 3，禁用会话复用）**：`lite_nginx` 单握手 CPU 全协议省 **11%–15%**（H1s `609` vs `715 µs`、H2 `683` vs `766 µs`、H3 `877` vs `1,004 µs`，p99 `7.59` vs `11.66 ms`）。
- **同源密码库消融（Tier 5，A1）**：将 OpenResty 切换为与 `lite_nginx` 字节级同源的 Release BoringSSL 后，`lite_nginx` 仍在 `H2 GET 64 KiB`（**2.01×**）、`H2 GET 1 MiB`（**2.79×**）与 `H3 GET 64 KiB`（**1.29×**）保持纯协议栈领先，`H3 GET 1 MiB` 收敛至 `0.95×`。

> [!NOTE]
> 完整 56 格全报文矩阵（`0 B`–`4 MiB`）、开环尾延迟曲线、单变量消融、WSL2 单机口径边界（含 `rmem_max=208 KiB` 下的 H3 大体量上行与 H1c `<= 4 KiB` 小包差距）及可复现脚本见 [feature/openresty_benchmark_report_20261206.md](feature/openresty_benchmark_report_20261206.md)、[feature/openresty_h1_h2_h3_benchmark_plan.md](feature/openresty_h1_h2_h3_benchmark_plan.md) 与 [`scripts/benchmark/openresty/`](scripts/benchmark/openresty/)；早期原生 Ubuntu 对比 Nginx 1.31.1 & OpenResty 1.25.3.2 报告归档于 [feature/all_benchmark_8.md](feature/all_benchmark_8.md)。

---

## 代码速览

### C++23 协程 HTTP 服务端（`fiber_lib`）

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

### 协程原生网关策略脚本（`lite_nginx`）

```javascript
directive backend = http "@api";

if ($header.x_canary == "1") {
    // 直接挂起在 fiber::async::Task 上，无需 Promise / await 语法
    return backend.proxyPass({
        headers: {"X-Route": "canary"}
    });
}

resp.sendJson(200, {status: "ready", path: $req.path});
```

---

## 60 秒体验（Docker）

无需本机安装 CMake 4.1 或 C++23 工具链，一键启动支持 HTTP/1.1（`:8080`）、HTTP/2 + HTTP/3（`:8443` TCP/UDP）、gzip 和脚本路由的 `lite_nginx`：

```bash
docker build -t fiber-lite-nginx .
docker run --rm -p 8080:8080 -p 8443:8443/tcp -p 8443:8443/udp fiber-lite-nginx
```

在另一个终端验证：

```bash
# HTTP/1.1 脚本接口
curl http://localhost:8080/health

# TLS + HTTP/2 路径参数与请求头绑定
curl -k --http2 "https://localhost:8443/api/42?src=docker" -H "X-Forwarded-For: 1.2.3.4"

# 异步 JSON 请求体回显脚本
curl -X POST http://localhost:8080/echo -H "Content-Type: application/json" -d '{"hello":"fiber"}'

# HTTP/3（需要支持 HTTP/3 的 curl）
curl -k --http3-only https://localhost:8443/health
```

---

## 快速开始

### 环境要求

- **Linux**（当前事件后端基于 `epoll`）。
- **CMake 4.1+**（可通过 `pip install "cmake>=4.1"` 或 Kitware 官方包获取）。
- **GCC 13+** 或 **Clang 17+**，且标准库支持 `std::expected` 等 C++23 特性。
- 首次配置通常需要网络；若依赖源码已缓存在 `temp/_deps` 或 `FIBER_DEPS_DIR`，可直接复用。

未显式指定编译器时，CMake 优先选择 Clang，其次 GCC。`fiber_lib` 仅链接 BoringSSL `crypto`，BoringSSL `ssl` 仅用于测试对端；仅在启用 `FIBER_BUILD_NACOS=ON` 时拉取 `protobuf-lite`/`protoc`。

### 源码构建与测试

```bash
cmake -S . -B build -G Ninja
cmake --build build
ctest --test-dir build --output-on-failure --parallel "$(nproc)"
```

启用 jemalloc 的 Release 构建：

```bash
cmake -S . -B build-release -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DFIBER_USE_JEMALLOC=ON
cmake --build build-release
ctest --test-dir build-release --output-on-failure
```

常见默认构建产物：

```text
build/fiber_tests
build/example/http1_echo
build/example/https_echo
build/example/dns_dig
build/example/http3_benchmark_server
build/example/http3_benchmark_client
build/apps/lite_nginx
```

运行示例与配置校验：

```bash
./build/example/http1_echo 8080
./build/example/dns_dig example.com
./build/apps/lite_nginx --check-config --config apps/lite_nginx/conf/docker.conf
```

全部示例与 HTTP/3 benchmark 说明见 [example/README.zh-CN.md](example/README.zh-CN.md)。

<details>
<summary><strong>构建选项与离线 / 镜像源覆盖</strong></summary>

| 选项 | 默认值 | 作用 |
| --- | --- | --- |
| `FIBER_BUILD_EXAMPLES` | `ON` | 构建 `example/` 下的程序。 |
| `FIBER_BUILD_TESTS` | `ON` | 在 GoogleTest 可用时构建核心和应用测试。 |
| `FIBER_BUILD_APPS` | `ON` | 构建从 `apps/` 自动发现的可运行应用。 |
| `FIBER_BUILD_NACOS` | `FIBER_BUILD_APPS` 初始值 | 构建可复用的 `fiber::nacos` 组件。 |
| `FIBER_BUILD_CAT` | `FIBER_BUILD_APPS` 初始值 | 构建可复用的 `fiber::cat` 组件。 |
| `FIBER_BUILD_PROMETHEUS` | `FIBER_BUILD_APPS` 初始值 | 构建可复用的 `fiber::prometheus` 组件。 |
| `FIBER_BUILD_HTTP_COMPRESSION` | `FIBER_BUILD_APPS` 初始值 | 构建 `fiber::http_compression`；`lite_nginx` 依赖此组件。 |
| `FIBER_BUILD_FUZZERS` | `OFF` | 使用 Clang、ASan 和 UBSan 构建 TLS、QUIC 和正则的 libFuzzer harness，并关闭 LTO。 |
| `FIBER_BUILD_CAT_DEMO` | `OFF` | 构建 CAT 客户端 demo。 |
| `FIBER_BUILD_PROMETHEUS_BENCHMARK` | `OFF` | 构建 Prometheus 记录路径 benchmark。 |
| `FIBER_FETCH_DEPS` | `ON` | 允许获取缺失的 GoogleTest、jemalloc 等可选依赖。 |
| `FIBER_USE_JEMALLOC` | `OFF` | 最终可执行程序链接 jemalloc。 |
| `FIBER_ENABLE_LTO` | `ON` | 工具链支持时启用 IPO/LTO。 |
| `FIBER_ALLOW_GCC_LTO` | `OFF` | 显式启用 GCC LTO；出于稳定性考虑默认关闭。 |
| `FIBER_ENABLE_UDP_GSO` | `ON` | 系统头文件支持时编译 Linux UDP GSO。 |
| `FIBER_FORCE_TIMERFD_POLLER` | `OFF` | 强制使用 timerfd poll timeout 路径，不使用 `epoll_pwait2`。 |
| `FIBER_ENABLE_BENCHMARK_TRACE` | `OFF` | 启用仅用于 benchmark 的热点路径统计。 |
| `FIBER_USE_LIBCXX` | `OFF` | Clang 工具链使用 libc++。 |
| `FIBER_STATIC_LIBCXX` | `ON` | `FIBER_USE_LIBCXX=ON` 时静态链接 libc++ runtime。 |

`FIBER_FETCH_DEPS=OFF` 会关闭 GoogleTest 和 jemalloc 的 fallback 下载，但不会阻止 BoringSSL 或启用 Nacos 时的 protobuf 源码填充；可用 `FIBER_DEPS_DIR` 指定预缓存目录。gzip 使用 `src/compression/` 内置实现，核心测试编译仓库内自带的 zlib 1.3.2 参考源码做差分检查，不依赖系统 zlib。

所有下载的源码归档均执行 SHA-256 校验，受限网络可覆盖为内部镜像：

| 依赖 | URL 变量 | SHA-256 变量 |
| --- | --- | --- |
| BoringSSL | `FIBER_BORINGSSL_URL` | `FIBER_BORINGSSL_SHA256` |
| protobuf | `FIBER_PROTOBUF_URL` | `FIBER_PROTOBUF_SHA256` |
| GoogleTest | `FIBER_GOOGLETEST_URL` | `FIBER_GOOGLETEST_SHA256` |
| jemalloc | `FIBER_JEMALLOC_URL` | `FIBER_JEMALLOC_SHA256` |

```cmake
set(FIBER_PROTOBUF_URL "https://mirror.example/protobuf-v21.12.tar.gz" CACHE STRING "" FORCE)
set(FIBER_PROTOBUF_SHA256 "<镜像归档的-sha256>" CACHE STRING "" FORCE)
FetchContent_MakeAvailable(fiber_gateway_cpp)
```

</details>

---

## 面向网关定制的脚本引擎

静态配置适合声明监听器和上游，C++ 保证热点数据面极致性能，但把每次灰度分流、请求头改写或多步上游编排都写成 C++ 意味着重新编译和发版。Fiber 的专用脚本引擎处在两者之间：

- **加载期编译校验**：未知宿主函数、参数个数不匹配、未捕获的 `$path.*` 变量或非法指令在接收流量前即被拦截。
- **请求级内存归属**：只读字节码跨请求共享，运行时对象归属请求独占的 `GcHeap`，避免全局 STW GC 抖动。
- **原生挂起底层协程**：异步宿主函数编译为专用操作码，VM 直接挂起在 `fiber::async::Task` 上并恢复执行，无需引入第二套事件循环或 V8/LuaJIT 桥接层。
- **显式能力边界**：宿主通过 `Library` 显式注册能力面（精简暴露但不等同于安全沙箱，宿主仍需配置请求体大小、堆上限与超时策略）。

完整语言规范、标准库、HTTP API 与 C++ 嵌入约定见 [脚本模块使用指南](docs/script-guide.zh-CN.md)（[English](docs/script-guide.md)）。

---

## 应用与可复用模块

下游项目可通过 `FetchContent` 按需引入核心库或可选组件：

```cmake
include(FetchContent)

FetchContent_Declare(
    fiber_gateway_cpp
    GIT_REPOSITORY https://github.com/fiber-net-gateway/fiber-gateway-cpp.git
    GIT_TAG <固定版本>)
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

使用核心运行时与协议栈可直接链接 `fiber_lib`；使用 `<fiber/http/GzipResponseWriter.h>` 可启用 `FIBER_BUILD_HTTP_COMPRESSION` 并链接 `fiber::http_compression`。

| 模块 / 应用 | 说明 |
| --- | --- |
| [AI Gateway](https://github.com/fiber-net-gateway/ai-gateway) | 基于 Fiber 构建的配套 LLM 网关（`ai-server` 权威仓库，见[迁移说明](apps/ai-server/README.md)）。 |
| [`apps/lite_nginx`](apps/lite_nginx/README.md) | 轻量级反向代理：nginx 风格配置、HTTP/1.1 + HTTP/2 + HTTP/3、TLS、WebSocket 代理、gzip 与内置脚本路由。 |
| [`apps/nacos`](apps/nacos/README.md) | `fiber::nacos` 客户端库：Nacos 2.x gRPC 传输、认证、ConfigService、NamingService、订阅与状态重放。 |
| [`apps/cat`](apps/cat/README.md) | `fiber::cat` 原生 CAT 3.0 客户端库。 |
| [`apps/prometheus`](apps/prometheus/README.md) | `fiber::prometheus` 固定 schema 指标库：EventLoop 独占分片与 Prometheus 文本导出。 |

更多约定见 [apps/README.md](apps/README.md)。

---

## 仓库结构

```text
.
├── include/fiber # fiber_lib 公共头文件（<fiber/...>）
├── src/          # 核心实现（event, async, net, tls, quic, http, dns, regex, compression, script, log, common）
├── example/      # 单文件可运行示例与 benchmark 工具
├── apps/         # 完整应用（lite_nginx）与可选可复用组件（nacos, cat, prometheus）
├── tests/        # 核心 GoogleTest 测试集（2,700+ CTest 用例）
├── fuzz/         # TLS、QUIC 与正则的 libFuzzer harness 及语料
├── docs/         # 稳定模块文档
├── feature/      # 设计说明、审计记录与 benchmark 报告
├── cmake/        # 工具链、依赖与 target 辅助配置
└── scripts/      # 构建、互操作与压测脚本
```

## 文档入口

- [示例](example/README.zh-CN.md) · [应用目录约定](apps/README.md)
- [脚本模块使用指南](docs/script-guide.zh-CN.md)（[English](docs/script-guide.md)） · [脚本函数签名 ABI](docs/script-function-signature-abi.md)
- [HTTP/1 连接池](docs/http1-connection-pool.md) · [HTTP/2 连接池](docs/http2-connection-pool.md)
- [Happy Eyeballs TCP 连接器](docs/happy-eyeballs-connector.md) · [TLS 客户端证书身份](docs/tls-client-identity.md)
- [TLS、QUIC 与正则模糊测试](fuzz/README.md) · [OpenSSL 互操作测试矩阵](scripts/interop/openssl_matrix.sh)
- [OpenResty 1.31.9.1 全协议压测报告（2026-12）](feature/openresty_benchmark_report_20261206.md) · [压测方案](feature/openresty_h1_h2_h3_benchmark_plan.md) · [历史全协议压测报告（#8）](feature/all_benchmark_8.md)
- 模块设计：[正则引擎](feature/regex.md) · [QUIC 客户端](feature/quic_client.md) · [QUIC v2 与版本协商](feature/quic_v2.md) · [HTTP/3 客户端](feature/http3_client.md) · [Nacos ConfigService](feature/nacos_config_service.md) · [Nacos NamingService](feature/nacos_naming_service.md) · [Prometheus 指标](feature/prometheus_cpp_metrics_design.md)

## 项目状态

Fiber Gateway 仍在积极开发中。核心运行时与协议栈已具备广泛的单测、差分测试、互操作与模糊测试覆盖，API 与应用 contract 仍可能持续演进。欢迎提交 Issue、压测对比与 PR。

## License

本项目采用 [MIT License](LICENSE)。
