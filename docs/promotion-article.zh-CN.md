# Fiber Gateway 社交媒体宣传文稿

> 本文档整理了可直接拷贝发布到各平台的宣传素材，包含：分平台备选标题、完整长文（知乎 / 掘金 / 微信公众号 / 博客 / CSDN）以及精简版快贴（V2EX / 开源社区）。

---

## 一、备选标题（按平台挑选）

- **知乎 / 掘金（痛点 + 性能反差）**：
  `嫌 Nginx 配置不灵活、又不想在配置里写 Lua：我用 C++23 从零撸了一套全栈网关框架，H2/H3 实测跑赢 Nginx 1.4~2.8 倍`
- **知乎（技术深度与故事感）**：
  `当你受够了 Nginx 的 if is evil 又不放心把 Lua 放进配置层：从 epoll 到 HTTP/3，造一个现代 C++23 协程网关需要做什么？`
- **微信公众号（架构视角）**：
  `抛弃 Lua 与复杂配置：一个 30 万行全栈自研的 C++23 协程网关框架（附对标 Nginx / OpenResty 全协议压测）`
- **掘金 / 博客（C++ 技术圈精准向）**：
  `开源一个零异常 C++23 协程网络与网关框架：自研 TLS 1.3 / QUIC / H3 / RE2 正则 / 协程原生脚本引擎`
- **V2EX（克制、直给）**：
  `[开源] 嫌 Nginx 配置不灵活、又觉得 Lua 当配置不安全，用 C++23 从零写了套全栈网关框架 Fiber Gateway（附对标 Nginx 压测）`

---

## 二、完整长文（知乎 / 掘金 / 微信公众号 / 博客）

> 项目地址：**https://github.com/fiber-net-gateway/fiber-gateway-cpp**（MIT 协议）

### 起因：夹在 Nginx 静态配置和 Lua 之间的两难

做过网关或反向代理开发的人，大概率都踩过同一个坑：

**Nginx 的静态配置在复杂业务面前太不灵活了。** 只要稍微超出“按路径转发”的范畴——比如根据多个 Header + Query + 请求体字段做灰度分流、先调一个内部鉴权/路由接口再决定转发到哪个上游、或者动态拼装改写响应头和 JSON——`nginx.conf` 很快就会写得像天书一样，更别提臭名昭著的 `if is evil` 和各种阶段执行顺序的隐蔽坑。

传统解法是上 OpenResty，把 **Lua / LuaJIT** 嵌进 Nginx。但真把 Lua 当成“加强版配置”往线上推的时候，我一直觉得心里不踏实，觉得 **Lua 作为配置层其实并不够安全、也不够克制**：

1. **它是一门通用动态语言，能力面和自由度太宽**：一不留神就容易写出全局状态污染、隐式全局变量、意料之外的动态行为；作为配置维护者，你总要操心如何裁剪和约束 `os`、`io`、`ffi` 等高危能力面。
2. **错误暴露太晚**：配置里拼错一个字段名、传错一个参数个数、引用了一个不存在的路由变量，静态检查拦不住，往往要等到线上流量真正打到那个分支才报错。
3. **跨运行时割裂**：在 C/C++ 数据面之上再挂一层外部脚本虚拟机，免不了跨语言桥接、数据反复拷贝，以及全局 GC 带来的延迟抖动。

于是从 2026 年初开始，我干脆起了个“有点疯狂”的念头：**能不能用现代 C++23 从底层开始，自己写一套高性能协程网关底座，顺便为网关配置专门设计一套“足够灵活、但严格受控”的嵌入式脚本引擎？**

一年下来，1,100 多次提交、核心与测试合计 30 多万行 C++23 代码，这个项目长成了现在的 **Fiber Gateway**。今天正式开源出来，跟大家聊聊它的设计、压测数据（包括目前不如 Nginx 的地方），也欢迎各位拍砖和提建议。

---

### 一、如果不写 `nginx.conf` 也不写 Lua，网关策略应该长什么样？

Fiber Gateway 自带了一个基于它构建的轻量反向代理 `lite_nginx`。它保留了 Nginx 风格的静态块配置来处理监听端口、TLS 证书、连接池和基础路由，把真正需要动态逻辑的地方交给自研的 **类 JS 字节码脚本引擎**。

先看两段真实的脚本代码。

**示例 1：编译期绑定的上游调用与条件代理**

```javascript
// 上游目标在“编译期”静态绑定到已声明的 upstream，运行时无法随意拼出任意目标地址
directive svc = http "@backend";

if ($header.x_canary == "1") {
    // 看起来像同步调用，实际直接挂起在 C++23 协程上，无需 Promise / await
    return svc.proxyPass({
        responseHeaders: {"X-Proxied-By": "fiber-canary"}
    });
}

// 也可以直接发起一次异步上游请求，再组装 JSON 返回
let r = svc.request({path: "/items", includeHeaders: true});
resp.sendJson(200, {
    upstreamStatus: r.status,
    contentType: r.headers["Content-Type"],
    body: r.body
});
```

**示例 2：编译期校验的路由与请求常量**

```javascript
// 挂载在 location /api/:id 下
resp.sendJson(200, {
    id: $path.id,                  // 若路由未捕获 :id，配置加载时直接编译报错
    src: $query.src,
    clientIp: $header.x_forwarded_for,
    method: $req.method,           // 未知的 $req.* 字段同样在编译期拦截
    httpVersion: $conn.http_version
});
```

为了解决“把通用脚本语言放进配置不安全、不可控”的问题，这套自研字节码 VM 做了四个刻意的克制设计：

1. **配置加载期编译 + 静态校验**：脚本只在配置加载时编译一次为只读字节码。未知的宿主函数、参数数量不匹配、未捕获的 `$path.*` 变量、非法的 `$req.*` 字段、无效的 `directive` 目标，全部在**上线接收第一条流量之前直接报错失败**，绝不拖到线上运行时才炸。
2. **静态上游绑定 + 显式最小能力面**：脚本里没有任何默认的文件系统、进程执行、FFI 或任意网络访问能力，能调什么完全由宿主通过 `Library` 显式注册；像 `directive svc = http "@backend";` 这种语法把上游目标锁死在编译期，大幅收窄配置误用带来的风险面。（当然，它定位是受控配置语言而非 OS 级安全沙箱，宿主侧依然配合 body 大小、堆内存和超时限制一起兜底。）
3. **请求级独占 `GcHeap`，告别全局 STW 停顿**：只读字节码跨请求共享，每个请求拥有自己独立的微型 `GcHeap`，请求结束内存随之回收。天然不存在跨请求全局变量污染，也没有全局 GC 卡顿。
4. **协程原生挂起，没有 `async/await` 染色**：`req.readJson()`、`svc.request()`、`svc.proxyPass()` 这类异步宿主函数在编译期直接生成专用异步字节码，运行时直接挂起在底层 `fiber::async::Task` 上。写策略的人像写同步代码一样直白，底层却是全异步非阻塞的。

---

### 二、性能实测：对标 Nginx 1.31.1 (QUIC) 与 OpenResty

网关的底线是性能。如果为了灵活把吞吐做崩了，那一切都免谈。

我们在同一台 **16 vCPU / 32 GiB Ubuntu Linux** 机器上做了端到端反向代理基准测试，严格绑核（`backend 0-3`、`proxy 4-9`、`loadgen 10-15`），全部 `Release + LTO + Clang 20 + libc++`，对比对象为 **Nginx 1.31.1 (QUIC)** 与 **OpenResty 1.25.3.2**。全流程零失败请求、H3 零 UDP 丢包，所有压测脚本和原始数据口径均公开在仓库 `feature/all_benchmark_8.md` 和 `scripts/benchmark/all/` 中。

#### 1. HTTP/2 反向代理（TLS 1.3，`h2load -t6 -c32 -m16 -D20s`）

| 场景 | `lite_nginx` RPS | Nginx RPS | OpenResty RPS | 对比 Nginx | 对比 OpenResty |
| --- | ---: | ---: | ---: | ---: | ---: |
| GET 1 KiB | **200,725** | 116,829 | 134,317 | **1.72×** | **1.49×** |
| GET 64 KiB | **24,596** | 11,765 | 8,745 | **2.09×** | **2.81×** |
| GET 1 MiB | **2,048** | 831 | 591 | **2.46×** | **3.47×** |
| POST echo 1 MiB | **1,006** | 383 | 279 | **2.63×** | **3.60×** |

#### 2. HTTP/3 反向代理（QUIC，按活跃 worker 归一化 RPS，0 丢包）

| 场景 | `lite_nginx` RPS/worker | Nginx RPS/worker | 对比 Nginx |
| --- | ---: | ---: | ---: |
| GET 1 KiB | **38,734** | 26,915 | **1.44×** |
| GET 64 KiB | **6,930** | 3,068 | **2.26×** |
| GET 1 MiB | **516** | 210 | **2.46×** |
| POST echo 1 MiB | **265** | 94 | **2.82×** |

#### 3. HTTP/1.1 反向代理（明文，`wrk -t6 -c256 -d20s`）—— 坦诚聊聊短板

| 场景 | `lite_nginx` RPS | Nginx RPS | OpenResty RPS | 对比 Nginx |
| --- | ---: | ---: | ---: | ---: |
| GET 1 KiB | 155,129 | **237,373** | **237,814** | 0.65× *（已知短板）* |
| GET 64 KiB | 81,519 | **96,752** | **96,855** | 0.84× |
| GET 1 MiB | 10,136 | 10,184 | 10,065 | 1.00× *（带宽封顶）* |
| POST echo 1 MiB | **6,187** | 2,233 | 2,253 | **2.77×** |

这里不藏着掖着：

- **为什么 H2 / H3 和流式大包明显更快？** 一方面 Fiber 默认做全链路零拷贝流式转发（不把请求体整包落盘或全量缓冲），另一方面我们在自研 TLS 记录层做了原位解密、批量封存、栈上合并写与自排水发送，配合重构后的 H2 帧调度，仅这一轮重构就在 H2 大体量场景下带来了 +10%~12% 的净吞吐提升（并用不走 TLS 记录层的 H3 做了反向对照，排除了机器波动）。
- **为什么明文 HTTP/1.1 1 KiB 落后 Nginx 35%？** 在极小包明文路径下，当前协程分层抽象与每请求开销相比 Nginx 极致压榨过的 C 状态机仍有差距。这个问题已经记在案，是接下来重点优化的方向。

---

### 三、为什么连协议栈都全栈自研？（C++23 极客向拆解）

为了把零拷贝、协程调度和内存生命周期从头到尾捏成一体，Fiber Gateway 的核心库 `fiber_lib` 没有拼装第三方网络库，**唯一链接的底层依赖只有 BoringSSL 的 `crypto` 密码原语**（连 `libssl` 都没有引入，CI 里甚至有脚本专门防止源码出现 `<openssl/ssl.h>`）。

整体分层架构如下（发知乎/公众号时可将下方 Mermaid 导出为图片）：

```mermaid
flowchart TB
    subgraph Apps["应用与可复用组件 (apps/)"]
        LN["lite_nginx (HTTP/1.1 + H2 + H3 反向代理)"]
        NACOS["fiber::nacos (gRPC 配置与服务发现)"]
        CAT["fiber::cat (CAT 3.0 客户端)"]
        PROM["fiber::prometheus (Loop 分片指标库)"]
        GZIPW["fiber::http_compression (Gzip 响应写入)"]
    end

    subgraph Policy["网关策略与基础组件"]
        SCRIPT["类 JS 字节码 VM 与请求级 GC (script/ + http_script/)"]
        REGEX["线性时间正则引擎 (regex/)"]
        GZIP["流式 Gzip · JSON · 日志 (compression/ + common/ + log/)"]
    end

    subgraph Proto["协议栈 (fiber_lib)"]
        HTTP["HTTP/1.1 · HTTP/2 · HTTP/3 · 连接池 · WebSocket (http/)"]
        QUIC["QUIC v1 & v2 · RFC 9368/9369 · Pacing · UDP GSO (quic/)"]
        TLS["TLS 1.2 / 1.3 引擎 (tls/) + BoringSSL crypto"]
        DNS["DNS 解析与缓存 · Happy Eyeballs (dns/ + net/)"]
    end

    subgraph Core["异步运行时 (fiber_lib)"]
        ASYNC["C++23 协程 · Task · Mutex · WaitGroup · Watch (async/)"]
        EVENT["多 Loop Linux epoll · 定时器 · IoBuf 零拷贝 (event/ + common/mem/)"]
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

整个仓库从底层到应用层全部自研：

- **零异常 C++23 协程运行时**：多 EventLoop Linux `epoll` 调度、惰性 `Task<T>` 协程、全库 **0 `throw`**（统一使用 `std::expected` 的 `IoResult<T>` 显式返回错误），配套协程感知的 `Mutex`、`RWLock`、`WaitGroup`、`Timeout`、`Watch`、`when_any`。
- **贯穿全栈的零拷贝缓冲**：`IoBuf` / `IoBufChain` 引用计数视图与散射聚集，从 socket 读入一路穿过 HTTP/1 解析、HPACK/QPACK、QUIC 重组甚至 gRPC Protobuf 解码。
- **自研 TLS 1.2 / 1.3 协议引擎**：完整的客户端与服务端握手状态机、0-RTT / Session Ticket、记录层批量封存与原位解密。
- **自研 QUIC v1 & v2 (RFC 9369) + 兼容版本协商 (RFC 9368)**：包含丢包恢复、拥塞控制、发送 Pacing 与 Linux UDP GSO。
- **自研 HTTP/1.1 + HTTP/2 + HTTP/3 全家桶**：自带连接池、WebSocket 隧道代理（同时支持 HTTP/1 Upgrade 和 HTTP/2/3 Extended CONNECT）、DNS 缓存与 Happy Eyeballs。
- **自研无外部依赖的线性时间正则引擎**：架构移植自 RE2，去掉了 Abseil 依赖；抗 ReDoS、支持 UTF-8 / 字节双模式，补齐了 RE2 本身没有的**流式匹配器 Scanner**、**Aho-Corasick 多字面量匹配器**和工作量预算（以能跑 OWASP CRS WAF 规则集为验收基线）。
- **自研流式 Gzip**：不依赖系统 `zlib`，直接服务全协议流式响应压缩。

如果你本身在学现代 C++23 协程、网络协议栈（TLS / QUIC / HTTP/2 / HTTP/3）或者字节码解释器，光把这份代码当“一站式无套壳源码参考”，我觉得也很值一个 Star。

---

### 四、不是玩具 Demo：测试纪律与现成生态组件

自研协议栈最怕变成“只能跑通 Hello World 的玩具”。为了确保每一层都经得起折腾，我们在工程验证上投入了接近核心代码一半的体量（12 万行测试代码）：

- **2,700+ CTest 用例**，GitHub Actions 多编译器矩阵 CI + `clang-tidy` 零告警门禁；
- **差分对拍测试**：测试侧引入 BoringSSL `libssl` 和 `zlib 1.3.2` 作为 Oracle，逐字节对拍自研 TLS 和 Gzip 实现；
- **真实互操作矩阵**：与 OpenSSL、ngtcp2、curl 做真机互通验证；
- **13 个 libFuzzer 模糊测试 Harness**：覆盖 TLS 握手/记录层、QUIC 编解码/重组/状态机、正则解析/流式匹配，配合 ASan + UBSan 持续扫雷。

除了核心库 `fiber_lib` 和 `lite_nginx`，仓库里还直接沉淀了一套面向生产微服务场景的组件（均可通过 CMake `FetchContent` 按需独立引入）：

- `fiber::nacos`：Nacos 2.x gRPC 配置中心与服务发现客户端
- `fiber::cat`：原生 CAT 3.0 分布式监控客户端
- `fiber::prometheus`：按 EventLoop 分片无锁采集的 Prometheus 指标库

同时，基于 Fiber 底座已经孵化出两个完整的**兄弟实战项目**（均包含 C++23 数据面 + React/Fastify Web 控制面 + Nacos 动态配置发布）：

- **[access-gateway](https://github.com/fiber-net-gateway/access-gateway)**（统一接入网关）：基于 Fiber 构建的 C++23 统一流量接入数据面 `access-server`（支持 HTTP/1.1 + HTTP/2 + HTTP/3、多 Host 隔离、编译期表达式条件路由与模板化转发），配套 Web 控制台实现配置校验、灰度发布、回滚与实例生效确认。
- **[ai-gateway](https://github.com/fiber-net-gateway/ai-gateway)**（LLM 大模型网关）：基于 Fiber（核心运行时 + HTTP + Nacos + CAT + Prometheus）构建的 C++23 LLM 代理数据面 `ai-server` 与管理控制面，兼容 OpenAI Chat Completions / Responses 及 Anthropic Messages 协议，支持鉴权授权、多 Provider 路由/重试/降级/熔断、SSE 流式转发、集群 Token 限流与异步调用审计。

---

### 五、60 秒本地体验（无需配 C++23 环境）

项目本身要求 CMake 4.1 + GCC 13 / Clang 17+，如果想先零成本跑起来看看效果，仓库自带了 `Dockerfile`，两行命令就能拉起支持 **HTTP/1.1 + HTTP/2 + HTTP/3 + Gzip + 脚本路由** 的 `lite_nginx`：

```bash
git clone https://github.com/fiber-net-gateway/fiber-gateway-cpp.git
cd fiber-gateway-cpp

docker build -t fiber-lite-nginx .
docker run --rm -p 8080:8080 -p 8443:8443/tcp -p 8443:8443/udp fiber-lite-nginx
```

另开一个终端直接体验：

```bash
# HTTP/1.1 脚本接口
curl http://localhost:8080/health

# TLS + HTTP/2 路径参数/Query/Header 静态常量绑定
curl -k --http2 "https://localhost:8443/api/42?src=docker" -H "X-Forwarded-For: 1.2.3.4"

# 异步读取 JSON Body 并回显
curl -X POST http://localhost:8080/echo -H "Content-Type: application/json" -d '{"hello":"fiber"}'

# HTTP/3（需 curl 支持 HTTP/3）
curl -k --http3-only https://localhost:8443/health
```

---

### 写在最后

目前项目仍在高频迭代中，还有很多可以打磨的地方（比如 HTTP/1.1 小包路径的每层开销优化、WAF 能力完善、更多生产观测特性等）。

因为平时埋头写代码不太擅长宣传，仓库目前在 GitHub 上 Star 还很少。如果你也在关注 **高性能网关、现代 C++23 协程、QUIC / HTTP/3、或者自研脚本引擎**：

- 欢迎来仓库逛逛、提 Issue 或讨论架构取舍；
- 如果觉得这份从零死磕全栈协议的诚意还不错，顺手点个 **Star** 就是对我继续维护下去最大的鼓励！

GitHub：**https://github.com/fiber-net-gateway/fiber-gateway-cpp**

---

## 三、V2EX / 开源社区精简版（直接复制发帖）

> **标题**：`[开源] 嫌 Nginx 配置不灵活、又觉得 Lua 当配置不安全，用 C++23 从零写了套全栈网关框架 Fiber Gateway`

写这个项目的初衷挺简单：日常用 Nginx 觉得静态配置太受限，复杂一点的路由改写、多上游编排根本写不动；但切 OpenResty 又一直觉得把 Lua 这种通用动态语言放进配置层不够安全可控（能力面宽、拼错字段要到运行时才炸、还有跨语言桥接和全局 GC 问题）。

于是用 C++23 自己撸了一套协程网关框架 **Fiber Gateway**（MIT 协议），也顺带把数据面全栈自研了一遍。

**核心特点：**

1. **面向网关定制的类 JS 字节码脚本引擎**：
   - 配置加载期编译检查：未注册函数、参数错配、未捕获的 `$path.*` 变量、未知 `$req.*` 字段上线前直接拦截；
   - 上游目标在编译期静态绑定（`directive svc = http "@backend";`），显式最小能力面，默认无 OS/IO/FFI；
   - 请求级独占 `GcHeap`，无跨请求污染、无全局 STW 停顿；
   - 异步调用（`req.readJson()`、`svc.proxyPass()`）直接编译为协程挂起指令，不用写 `Promise` / `await`。
2. **全栈自研 C++23 数据面（0 `throw` + `std::expected` + 全链路零拷贝 `IoBuf`）**：
   - 仅依赖 BoringSSL `crypto` 密码原语（不链接 `libssl`），仓库内自研 TLS 1.2/1.3、QUIC v1/v2 (RFC 9368/9369) + UDP GSO、HTTP/1.1/2/3、WebSocket、无外部依赖的 RE2 线性时间正则引擎（抗 ReDoS）、流式 Gzip。
3. **压测数据（同机绑核，对比 Nginx 1.31.1 QUIC 与 OpenResty 1.25.3.2，脚本全开源）**：
   - **HTTP/2 (TLS 1.3)**：`lite_nginx` 达到 Nginx 的 **1.72×~2.63×**（GET 1K 200k RPS vs 116k），OpenResty 的 **1.49×~3.60×**；
   - **HTTP/3 (QUIC)**：按活跃 worker 归一化达到 Nginx 的 **1.44×~2.82×**，全程 0 丢包；
   - **HTTP/1.1**：POST 1 MiB 为 Nginx 的 **2.77×**；但坦诚说 **GET 1 KiB 目前落后 Nginx 约 35%**，还在继续抠小包开销。
4. **配套与质量**：2,700+ CTest、BoringSSL/zlib 差分对拍、OpenSSL/ngtcp2/curl 互操作、13 个 libFuzzer + ASan/UBSan + CI + `clang-tidy` 零告警；自带 `lite_nginx`、`fiber::nacos`、`fiber::cat`、`fiber::prometheus`，并已支撑两个兄弟项目落地：统一接入网关 [access-gateway](https://github.com/fiber-net-gateway/access-gateway) 与大模型网关 [ai-gateway](https://github.com/fiber-net-gateway/ai-gateway)。

**60 秒 Docker 尝鲜（H1 + H2 + H3 + 脚本路由）：**

```bash
git clone https://github.com/fiber-net-gateway/fiber-gateway-cpp.git && cd fiber-gateway-cpp
docker build -t fiber-lite-nginx .
docker run --rm -p 8080:8080 -p 8443:8443/tcp -p 8443:8443/udp fiber-lite-nginx
```

GitHub：https://github.com/fiber-net-gateway/fiber-gateway-cpp

平时不太会推广，目前 Star 寥寥无几，欢迎大家看看代码、提提意见，觉得有意思的话求个 Star 支持！
