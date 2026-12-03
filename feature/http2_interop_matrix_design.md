# HTTP/2 双向交叉验证矩阵与 Metric 设计方案

## 1. 背景与目标

### 1.1 行业现状

HTTP/2（RFC 7540 / RFC 9113）与 QUIC 不同，行业内不存在由标准组织维护、开箱即用的容器化 N×M 双向 Runner（类似 `quic-interop-runner`）。主流 HTTP/2 实现（`nghttp2`、Nginx、Envoy、H2O、`curl`、Go `x/net/http2`、Rust `hyper/h2`）普遍采用**分维度事实标准组合**：

- **Server 侧协议合规**：`summerwind/h2spec`（业界公认的 HTTP/2 服务端 RFC 合规基准）；
- **HPACK 双向编解码**：`http2jp/hpack-test-case`（标准化阶段沉淀的多实现编码语料库）+ 第三方解码器互验；
- **真实生态互通**：对接参考实现（`nghttp2` / `curl` / Nginx）；
- **Client 侧边界与异常合规**：使用可编程帧级测试桩（如 Go `golang.org/x/net/http2.Framer`）主动向 Client 注入边界与畸形帧，补齐业界缺乏“服务端版 `h2spec`”的空白。

### 1.2 项目现状

当前仓库的 HTTP/2 测试以单元/白盒及“自研 Client ↔ 自研 Server”为主（约 300+ 个 CTest 用例），尚未建立对标 TLS（`scripts/interop/openssl_matrix.sh`）的系统化跨实现交叉验证套件与可量化 Metric 体系。

### 1.3 设计约束（硬原则）

1. **严格零新增 HTTP/2 协议特性**：本方案只验证本项目**已经实现**的 HTTP/2 能力。未实现或设计上刻意不支持的特性，以版本化豁免清单显式排除，不借测试倒逼实现额外特性。
2. **零侵入核心库**：新增探针仅依赖 `include/fiber/http/` 公开接口，不修改 `src/http/` 协议实现，也不引入私有头文件依赖。
3. **可重复、可量化、可设门禁**：全部用例在本地 loopback 临时端口与临时 PKI 下无状态运行，每次执行产出终端汇总表与机器可读的 `metrics.json`。
4. **复用仓库现有资产**：直接复用 `scripts/build_nginx.sh` 构建的 `temp/nginx-install/sbin/nginx`（Nginx 1.31.3）、本机带 `nghttp2` 的 `curl` 以及 `go` 工具链。

---

## 2. 协议能力基线（已实现 vs 明确豁免）

本节依据当前源码确定验证边界，后续每条用例与 Metric 均严格落在此边界内。

### 2.1 已实现能力（纳入交叉验证）

| 能力域 | 实现位置 | 纳入验证的具体行为 |
|---|---|---|
| **协商与传输** | `include/fiber/http/endpoint/Http2Endpoint.h`、`include/fiber/http/Http2ClientConnection.h` | TLS 1.2/1.3 ALPN `{h2}` 强制协商、`{h2, http/1.1}` 降级、无 ALPN 降级 HTTP/1；明文 prior-knowledge `h2c`（`allow_http1 = false`）；Client TLS ALPN 与明文直连 |
| **核心帧与状态机** | `src/http/Http2Connection.cpp`、`include/fiber/http/Http2Protocol.h` | `DATA`（含 `PADDED`、`END_STREAM`）、`HEADERS`（含 `PADDED`、跳过 `PRIORITY` 5 字节前缀、`END_HEADERS`、`END_STREAM`）、`CONTINUATION`（严格禁止中间插帧）、`SETTINGS`（`HEADER_TABLE_SIZE`、`ENABLE_PUSH`、`MAX_CONCURRENT_STREAMS`、`INITIAL_WINDOW_SIZE`、`MAX_FRAME_SIZE`、`MAX_HEADER_LIST_SIZE`、`ENABLE_CONNECT_PROTOCOL` 及 ACK）、`PING` / `PING ACK`（含保活 ping）、`WINDOW_UPDATE`（连接级 + 流级）、`RST_STREAM`、`GOAWAY` |
| **未知帧与扩展帧容错** | `src/http/Http2Connection.cpp`（`consume_incoming_frame_payload`） | RFC 9218 `PRIORITY_UPDATE` 及未知类型帧静默忽略，不破坏连接或流状态 |
| **Server Push 防御** | `src/http/Http2Connection.cpp`（`handle_push_promise_payload`、`apply_settings_parameter`） | Server 收到 `PUSH_PROMISE` 报 `PROTOCOL_ERROR`；Client 固定发 `ENABLE_PUSH=0`，收到对端 `ENABLE_PUSH=1` 报 `PROTOCOL_ERROR`；Client 在初始 `SETTINGS ACK` 前收到合法在途 `PUSH_PROMISE` 时解码并同步 HPACK 动态表、随后发 `RST_STREAM(CANCEL)`；ACK 后收到 `PUSH_PROMISE` 报 `PROTOCOL_ERROR` |
| **HPACK 编解码** | `include/fiber/http/Http2HpackDecoder.h`、`src/http/Http2HpackEncoder.cpp`、`src/http/Http2HpackDiscardSink.cpp` | 解码端：完整静态表 + 动态表（含表大小更新与淘汰）+ Huffman 解码 + `max_header_field_size` / `max_header_list_size` 限制 + 丢弃流时保持动态表同步；编码端：无状态静态表 + 字面量（不索引）+ Huffman，每块头部固定发送 dynamic table size = 0（`0x20`） |
| **HTTP 语义** | `src/http/ServerHttp2Request.cpp`、`src/http/ClientHttp2Request.cpp`、`include/fiber/http/ClientHttp2Exchange.h` | 无 body 请求、双向流式 body、1xx Informational（100 / 103）、请求与响应 Trailers、经典 `CONNECT` 隧道（RFC 9113 §8.5）、RFC 8441 Extended CONNECT（`:protocol` + `SETTINGS_ENABLE_CONNECT_PROTOCOL`） |
| **流控与背压** | `src/http/Http2Connection.cpp`、`src/http/Http2Stream.cpp` | 连接级/流级收发窗口管理、`SETTINGS_INITIAL_WINDOW_SIZE` 动态调整（含窗口变为负值后经 `WINDOW_UPDATE` 恢复）、窗口溢出（`> 2^31 - 1`）与增量为 0 的错误处理、慢读端背压 |
| **多路复用与连接池** | `include/fiber/http/Http2ConnectionPoolCore.h`、`include/fiber/http/Http2ServerOptions.h` | 单连接并发多流交错收发、`MAX_CONCURRENT_STREAMS` 限流与动态调整、`RST_STREAM` 隔离、`GOAWAY` 优雅排空（在途流完成 + 新流切新连接）、空闲超时、服务端 `drain` |

### 2.2 明确未实现能力（显式豁免，不纳入失败判定）

| 未实现项 | 代码依据 / 原因 | 在验证方案中的处理 |
|---|---|---|
| **`Upgrade: h2c`**（HTTP/1.1 明文升级） | `Http2Endpoint.h` 设计决策 D6 明确不支持 | 仅测试 TLS ALPN `h2` 与明文 prior-knowledge `h2c` |
| **Server Push 发送与消费** | Client 固定 `ENABLE_PUSH=0`，`max_local_push_streams = 0` | 仅验证上述防御性拒绝/取消语义，不测试推送资源消费 |
| **RFC 7540 `PRIORITY` 帧调度与校验** | `Http2Connection.cpp` 中 `Priority` 走 `default:` 忽略；RFC 9113 已废弃该优先级树机制 | `h2spec` 中 RFC 7540 §5.3 / §6.3 的 `PRIORITY` 校验用例列入版本化豁免清单 |
| **RFC 9218 `PRIORITY_UPDATE` 调度** | `Http2Connection.cpp` 注释明确暂未实现重排优先级，按扩展帧忽略 | 仅验证收到 `PRIORITY_UPDATE` 时连接不报错、业务正常 |
| **HPACK 编码端动态表压缩** | `Http2HpackEncoder.cpp` 刻意无状态并发送 `table size = 0` | HPACK 编码交叉验证只考核**第三方解码无损还原率 = 100%**，不考核动态表压缩比 |
| **其他扩展帧（`ALTSVC` / `ORIGIN` 等）** | 未实现 | 仅验证按未知帧安全忽略 |

### 2.3 `h2spec` 固定豁免清单设计

为防止“豁免黑洞”，所有 `h2spec` 豁免项必须精确到单条用例 ID 并写入受版本控制的 `scripts/interop/http2_h2spec_exemptions.txt`，格式为：

```text
# <h2spec_case_id> | <reason>
http2/5.3.1/1 | RFC 9113 deprecated PRIORITY tree; PRIORITY frame ignored by design
http2/5.3.1/2 | RFC 9113 deprecated PRIORITY tree; HEADERS PRIORITY self-dep ignored by design
http2/6.3/1   | RFC 9113 deprecated PRIORITY frame; stream_id=0 check not implemented
http2/6.3/2   | RFC 9113 deprecated PRIORITY frame; length!=5 check not implemented
```

> 规则：禁止使用通配符豁免整个 section；首次落地跑完 `h2spec` 后，仅允许将“确属 2.2 未实现特性”的条目加入该文件，其余真实协议缺陷一律记为失败或跟踪修复。

---

## 3. 整体架构与目录布局

### 3.1 验证拓扑

```mermaid
flowchart LR
    Runner["scripts/interop/http2_matrix.sh"] --> AxisA["轴 A: 外部 Client -> 本项目 Server"]
    Runner --> AxisB["轴 B: 本项目 Client/Pool -> 外部 Server"]
    Runner --> AxisC["轴 C: HPACK 离线双向交叉"]

    AxisA --> H2Spec["h2spec (RFC 合规)"]
    AxisA --> Curl["curl (nghttp2) + h2load"]
    AxisA --> GoCli["Go x/net/http2 Client / Framer"]
    H2Spec --> ProbeS["example/http2_probe --mode server"]
    Curl --> ProbeS
    GoCli --> ProbeS

    AxisB --> ProbeC["example/http2_probe --mode client / pool"]
    ProbeC --> Nginx["Nginx 1.31.3 (temp/nginx-install)"]
    ProbeC --> GoSrv["Go x/net/http2 Framer 自定义桩"]

    AxisC --> Corpus["http2jp/hpack-test-case"]
    Corpus --> GoHpack["Go hpack-verify"]
    GoHpack <--> ProbeH["example/http2_probe --mode hpack"]

    Runner --> Report["终端汇总表 + metrics.json"]
```

### 3.2 新增文件布局

所有新增代码均位于 `example/` 与 `scripts/interop/`，第三方工具与测试语料下载/构建到被 `.gitignore` 忽略的 `temp/` 下：

```text
example/
  CMakeLists.txt                              # FIBER_SIMPLE_EXAMPLES 追加 http2_probe
  http2_probe.cpp                             # 本项目 HTTP/2 Server / Client / Pool / HPACK 探针

scripts/interop/
  prepare_http2_interop_tools.sh              # 准备 temp/http2-interop-tools/{h2spec, hpack-test-case, h2harness}
  http2_h2spec_exemptions.txt                 # 固定版本化的 h2spec 豁免清单
  http2_matrix.sh                             # 一键矩阵运行器、Metric 汇总器与门禁判定
  http2_harness/                              # 独立 Go module（仅依赖标准库 + golang.org/x/net/http2）
    go.mod
    go.sum
    cmd/h2harness/main.go
    internal/server_cases/                    # 面向本项目 Client 的 Framer 边界/负向服务端剧本
    internal/client_cases/                    # 面向本项目 Server 的业务/帧边界客户端剧本
    internal/hpack_verify/                    # http2jp/hpack-test-case 双向校验器
    internal/report/                          # 统一 JSON 结果结构
```

---

## 4. 核心组件实现规格

### 4.1 `example/http2_probe.cpp`

`http2_probe` 仅使用公开头文件（`Http2Endpoint.h`、`Http2ClientConnection.h`、`ClientHttp2Exchange.h`、`Http2ConnectionPoolCore.h`、`Http2HpackDecoder.h`、`Http2HpackEncoder.h`、`Server.h`、`EventLoopGroup.h`），提供 4 种模式：

#### (1) `--mode server`

封装 `fiber::http::Server` + `fiber::http::Http2Endpoint`，用于承接 `h2spec`、`curl`、`h2load` 与 Go Client。

- **关键 CLI 参数**：
  - `--listen <ip:port>`（支持端口 `0`，启动后在 stdout 首行打印 `READY {"port":<actual_port>}`，避免端口竞态）
  - `--cert <pem> --key <pem>`（不传则为明文模式）
  - `--allow-http1 <0|1>`（对应 `Http2Endpoint::Options::allow_http1`）
  - `--enable-connect-protocol <0|1>`（对应 `Http2ServerOptions::enable_connect_protocol`）
  - `--max-header-field-size <bytes>`、`--max-header-list-size <bytes>`
  - `--idle-timeout-ms <ms>`、`--read-timeout-ms <ms>`、`--write-timeout-ms <ms>`
  - `--workers <n>`（默认 1，多 worker 场景可设 2~4）
  - `--stats-file <path>`（收到 `SIGTERM`/`SIGINT` 执行 `server.drain()` 优雅退出后，写出服务端统计 JSON）

- **内置确定性路由契约**（无外部状态，方便所有异构客户端断言）：
  - `GET /` / `GET /ping`：`200 OK`，body `ok`（兼供 `h2spec` 默认根路径测试）
  - `HEAD /bytes?size=N`：`200 OK`，`content-length: N`，无 body
  - `GET /bytes?size=N&chunk=C&delay_ms=D`：生成确定性伪随机字节流（按固定种子 PRNG，客户端与服务端可独立核对 SHA-256），按 `chunk` 分片发送，可选片间延迟 `delay_ms`
  - `POST /echo`：全双工流式回显（边 `read_body` 边 `write_body`），可覆盖大于 64 KiB 窗口的双向流控
  - `GET /headers-echo`：将请求方法、路径、所有解码后 header（含合并后的 `cookie`）以规范 JSON 返回
  - `GET /large-headers?count=N&vlen=L`：返回 `N` 个长度为 `L` 的自定义响应头，触发服务端 `HEADERS` + 多帧 `CONTINUATION`
  - `GET /1xx?info=103&final=200`：先发 Informational 响应头（带 `link` 头），再发 Final 响应与 body
  - `POST /trailers` / `GET /trailers?body_size=N`：读取请求 Trailers 并写入响应 Trailers（`x-req-trailer-echo`、`x-body-sha256`、`x-trailer-ok: 1`），`body_size=0` 覆盖无 body 纯 Trailers
  - `POST /slow-read?chunk=C&delay_ms=D`：服务端限速消费请求体，触发客户端发流背压
  - `CONNECT <authority>`：经典 RFC 9113 §8.5 隧道回显（返回 `200`，之后循环回显收到的数据流直至半闭/结束，不发 Trailers）
  - `CONNECT /ext-connect`（带 `:protocol: websocket`）：验证 RFC 8441 Extended CONNECT，返回 `200` 后双向透传回显数据
  - `GET /delay?ms=D`：延迟 `D` ms 后返回 `200`，用于测试 `GOAWAY` 优雅排空、`drain` 与并发 `RST_STREAM`

#### (2) `--mode client`

封装单条 `Http2ClientConnection`，用于对接 Nginx 1.31.3 与 Go Framer 服务端桩。

- **关键 CLI 参数**：
  - `--host <ip> --port <port> [--tls --ca <pem> --sni <name>]`
  - `--method <GET|POST|HEAD|CONNECT> --path <path> [--authority <auth>] [--protocol <proto>]`
  - `--header <k:v>`（可重复）、`--trailer <k:v>`（可重复）
  - `--body-size <N> --body-chunk <C> --body-delay-ms <D>`（使用固定种子确定性字节流）
  - `--concurrency <K> --repeat <R>`（单连接并发打开 `K` 条流，重复 `R` 轮）
  - `--cancel-after-bytes <B>`（收/发到达阈值后调用 `exchange.cancel()`，验证 `RST_STREAM` 不影响同连接其他流）
  - `--initial-stream-recv-window <N>`、`--max-frame-size <N>`、`--max-header-field-size <N>`、`--max-header-list-size <N>`、`--local-concurrent-streams-limit <N>`
  - `--timeout-ms <ms>`、`--graceful-shutdown <0|1>`

- **输出单行 JSON 契约**：
  ```json
  {
    "mode": "client",
    "connect_ok": true,
    "connect_err": "None",
    "extended_connect_support": "Enabled",
    "peer_goaway_received": false,
    "terminal_error": "None",
    "dangling_streams": 0,
    "elapsed_ms": 42,
    "streams": [
      {
        "index": 0,
        "stream_id": 1,
        "ok": true,
        "err": "None",
        "info_statuses": [103],
        "status_code": 200,
        "body_bytes": 131072,
        "body_sha256": "...",
        "headers": {"content-type": ["application/octet-stream"]},
        "trailers": {"x-trailer-ok": ["1"]}
      }
    ]
  }
  ```

#### (3) `--mode pool`

封装 `Http2ConnectionPoolCore`，专门验证连接池在真实异构服务端上的生命周期：

- 覆盖 `max_connections_per_group`、`local_concurrent_streams_limit`、`idle_timeout`、对端发 `GOAWAY` 时的在途流保护与自动切新连接、`shutdown()` + `join()` 无残留。
- 输出在 `client` JSON 基础上增加：`dials_total`、`dial_failures`、`post_join_conn_total`、`post_join_idle_total`、`distinct_local_ports`（用于证明 `GOAWAY` 后确实切到了新 TCP 连接）。

#### (4) `--mode hpack`

纯离线 stdin/stdout JSONL 驱动，直接调用 `Http2HpackDecoder` 与 `Http2HpackEncoder`：

- 输入 `{"op":"decode","max_table_size":4096,"blocks":["<hex>", ...]}` → 连续解码同一连接上下文内的多个 header block（保留动态表状态），输出每个 block 解码出的 `[[name, value], ...]` 与错误码。
- 输入 `{"op":"encode","blocks":[[[name, value], ...], ...]}` → 使用 `Http2HpackEncoder` 逐块编码，输出 `["<hex>", ...]` 供 Go `hpack` 解码回验。

### 4.2 Go 帧级互通桩 `scripts/interop/http2_harness`

使用 Go 标准库 + `golang.org/x/net/http2`（含 `http2.Framer` 与 `http2/hpack`），构建单一二进制 `temp/http2-interop-tools/h2harness`，提供 3 个子命令：

1. **`h2harness server --case <id> --listen 127.0.0.1:0 [--tls --cert ... --key ...]`**
   - 启动后首行输出 `READY {"port":<p>}`，随后按 `<id>` 剧本驱动 `http2.Framer` 与 `http2_probe` 交互，结束后打印服务端侧观察 JSON（收到的 frame 序列、是否收到 `GOAWAY`/`RST_STREAM` 及具体 `ErrorCode`、校验到的请求体 SHA-256、连接关闭原因）。
   - 核心价值：将所有对 Client 侧的边界/负向场景变成确定性脚本，精准观测 Client 端发出的 `ErrorCode`（支撑 L1/L2 错误精度指标）。

2. **`h2harness client --case <id> --target 127.0.0.1:<p> [--tls --ca ...]`**
   - 面向 `http2_probe --mode server`，执行 `h2spec` 和 `curl` 难以表达的组合场景（如：发请求 Trailers、发起 1xx 校验、发 `SETTINGS_INITIAL_WINDOW_SIZE` 动态压成负窗口后恢复、发起 RFC 8441 Extended CONNECT、发未知扩展帧 + `PRIORITY_UPDATE` 后继续正常请求、主动 `GOAWAY` / 半包 EOF）。

3. **`h2harness hpack-verify --corpus <dir> --probe <http2_probe>`**
   - 遍历 `http2jp/hpack-test-case` 下所有实现目录（`nghttp2`、`go-hpack`、`python-hpack`、`node-http2`、`haskell-http2`、`swift-nio-hpack` 等）的全部 `story_*.json`：
     - **Decode 校验**：将 story 中的 `wire` hex 序列交给 `http2_probe --mode hpack` 解码，与 story 期望 `headers` 逐项精确比对；
     - **Encode 校验**：将 story 中的 `headers` 序列交给 `http2_probe --mode hpack` 编码，再用 Go `hpack.NewDecoder` 解码还原，与原始 `headers` 逐项精确比对。

### 4.3 外部参考 Peer 与环境准备

`scripts/interop/prepare_http2_interop_tools.sh` 负责一次性准备外部依赖到 `temp/http2-interop-tools/`（全部固定版本/commit，支持离线复用）：

1. **`h2spec`**：通过 Go 构建固定 tag（如 `v2.6.0`）到 `temp/http2-interop-tools/h2spec`。
2. **`http2jp/hpack-test-case`**：拉取固定 commit 到 `temp/http2-interop-tools/hpack-test-case`。
3. **`h2harness`**：`go build` 编译到 `temp/http2-interop-tools/h2harness`。
4. **Nginx 1.31.3**：检测 `temp/nginx-install/sbin/nginx`，不存在时提示/调用 `scripts/build_nginx.sh`。运行时在临时目录生成隔离 `nginx.conf`（支持 TLS `http2 on;` 与 h2c `http2 on;`，配置静态大文件、`limit_rate` 慢流、以及小 `keepalive_requests` 触发真实 Nginx `GOAWAY`）。
5. **`curl` / `h2load`**：优先使用系统 `curl`（验证 `curl --version` 包含 `nghttp2`）与 `temp/http-bench-tools` 中的 `h2load`（若不存在则仅标记该 peer 跳过，不影响主矩阵运行）。

---

## 5. 双向交叉验证 Case Catalog

每个用例拥有全局唯一 ID：`<Axis>-<Domain>-<Seq>`，严格对应已实现特性。

### 5.1 轴 A：外部 Client → 本项目 Server（`Http2Endpoint`）

| Case ID | Peer | 场景描述 | 预期与校验点 |
|---|---|---|---|
| `S-D1-01` | `curl` | TLS 1.3 ALPN `h2`（`allow_http1=true`） | 协商 `HTTP/2`，返回 `200` 与正确 body |
| `S-D1-02` | `curl` | TLS 1.2 ALPN `h2` | 协商 `HTTP/2`，返回 `200` |
| `S-D1-03` | `curl` | TLS 降级 `--http1.1`（`allow_http1=true`） | 协商 `HTTP/1.1`，返回 `200` |
| `S-D1-04` | `curl` | TLS 强制 H2（`allow_http1=false`）用 `--http1.1` 访问 | 握手/连接被拒绝（L1） |
| `S-D1-05` | `curl` | 明文 `h2c` prior-knowledge（`--http2-prior-knowledge`，`allow_http1=false`） | `HTTP/2` `200` |
| `S-D1-06` | Go raw TCP | 明文 `h2c` 发送非法 connection preface | 服务端拒绝并关闭连接（L1） |
| `S-D2-01` | `curl` | `GET /ping` 无 body + `HEAD /bytes?size=65536` | 状态码、headers、0 字节 body |
| `S-D2-02` | `curl` | `GET /bytes?size=2097152&chunk=24576`（2 MiB，跨多帧且远超 64 KiB 初始窗口） | 全量接收，SHA-256 一致 |
| `S-D2-03` | `curl` | `POST /echo` 上传 1 MiB 数据 | 回显字节数与 SHA-256 100% 一致 |
| `S-D2-04` | Go `Framer` | 0 字节 `DATA` + `END_STREAM`（在 `HEADERS` 无 `END_STREAM` 后） | 服务端正确结束请求体并返回 `200` |
| `S-D3-01` | Go `Framer` | 第三方动态表高频复用的连续多流请求（含表扩容/缩容/清零） | `/headers-echo` 返回与原始头 100% 一致 |
| `S-D3-02` | Go `Framer` | 请求头拆分为 `HEADERS` + 3 个 `CONTINUATION` 帧 | `/headers-echo` 完整还原 |
| `S-D3-03` | Go `Framer` | 访问 `/large-headers?count=200&vlen=128`，验证服务端发出多帧 `CONTINUATION` | Go Client 完整解码全部 200 个响应头 |
| `S-D3-04` | Go `Framer` | 带 `PADDED` 标志的 `HEADERS` 与 `DATA` 帧 + 带 `PRIORITY` 标志的 `HEADERS` | 正确剥离 padding 与 5 字节 priority 前缀 |
| `S-D3-05` | Go `Framer` | 请求携带多个独立 `cookie` 头字段 | `/headers-echo` 按 RFC 9113 §8.2.3 正确合并 |
| `S-D3-06` | Go `Framer` | 单个字段超 `max_header_field_size` / 总头表超 `max_header_list_size` | 拒绝请求/连接（L1），L2 期望 `ENHANCE_YOUR_CALM` |
| `S-D3-07` | Go `Framer` | 非法大写头名 / `connection: keep-alive` / 缺失伪头 | 拒绝请求（L1），L2 期望 `PROTOCOL_ERROR` |
| `S-D4-01` | Go `Client` | `GET /1xx?info=103&final=200` | 先收到 `103` 与 `link` 头，再收到 `200` 与 body |
| `S-D4-02` | Go `Framer` | `POST /trailers` 带请求 Trailers + 校验响应 Trailers | 服务端正确回显请求 Trailers，客户端收到响应 Trailers |
| `S-D4-03` | Go `Framer` | `GET /trailers?body_size=0`（无 body 纯 Trailers） | 客户端收到 `200` headers 后直接收到 Trailers + `END_STREAM` |
| `S-D4-04` | Go `Framer` | 经典 `CONNECT`（仅 `:method` + `:authority`）双向透传 | 返回 `200`，隧道双向字节回显一致 |
| `S-D4-05` | Go `Framer` | RFC 8441 Extended CONNECT（`enable_connect_protocol=1` vs `=0`） | 开启时通告 `SETTINGS_ENABLE_CONNECT_PROTOCOL=1` 并透传成功；关闭时拒绝含 `:protocol` 的请求 |
| `S-D5-01` | Go `Framer` | Client 声明极小 `INITIAL_WINDOW_SIZE=128` 接收 64 KiB 响应 | 零死锁，完整收完且 SHA-256 一致 |
| `S-D5-02` | Go `Framer` | 响应发送中途通过 `SETTINGS_INITIAL_WINDOW_SIZE` 将服务端流发窗口压为负值，随后发 `WINDOW_UPDATE` 恢复 | 零报错、零死锁、数据完整 |
| `S-D5-03` | Go `Framer` | `POST /slow-read` 触发客户端背压 + 服务端按低水位持续发 `WINDOW_UPDATE` | 客户端正常完成大包上传，不提前超时 |
| `S-D6-01` | Go `Client` / `h2load` | 单连接 32 并发流交错大/小请求（混合 GET/POST echo） | 0 失败、0 串流、所有 SHA-256 一致 |
| `S-D6-02` | Go `Framer` | 并发 4 流中对 1 条流发 `RST_STREAM(CANCEL)` | 其余 3 条流正常完成，连接保持可用 |
| `S-D6-03` | Go `Framer` | 发送 `PING` 校验回包 `PING ACK` payload 精确一致 | 8 字节 opaque data 原样回显 |
| `S-D6-04` | Go `Framer` | 服务端 `idle_timeout` 到期优雅关闭 & `SIGTERM` 触发 `drain` 等待在途 `/delay` 流完成 | 收到 `GOAWAY(NO_ERROR)`，在途流完成，无残留流 |
| `S-D7-01` | **`h2spec`** | TLS ALPN `h2` 全量 `h2spec`（排除 `http2_h2spec_exemptions.txt`） | 非豁免用例 100% 通过 |
| `S-D7-02` | **`h2spec`** | 明文 `h2c` 全量 `h2spec`（排除 `http2_h2spec_exemptions.txt`） | 非豁免用例 100% 通过 |
| `S-D7-03` | Go `Framer` | 发送 `PRIORITY_UPDATE`（type `0x10`）与未知扩展帧（type `0xfe`）后发正常请求 | 连接保持健康，正常请求返回 `200` |
| `S-D7-04` | Go `Framer` | 向服务端发 `PUSH_PROMISE` | 服务端拒绝（L1），L2 期望 `GOAWAY(PROTOCOL_ERROR)` |
| `S-D7-05` | Go `Framer` | `HEADERS` 未带 `END_HEADERS` 后插入 `PING` 帧 | 服务端拒绝（L1），L2 期望 `GOAWAY(PROTOCOL_ERROR)` |
| `S-D8-01` | Go raw TCP | 在 `HEADERS` / `DATA` 半帧处突然 TCP RST / EOF | 服务端不崩溃、清理流表、`dangling_streams == 0` |

### 5.2 轴 B：本项目 Client / Pool → 外部 Server

| Case ID | Peer | 场景描述 | 预期与校验点 |
|---|---|---|---|
| `C-D1-01` | Nginx 1.31.3 | TLS 1.3 ALPN `h2` 建连与 GET | `200 OK`，body 一致 |
| `C-D1-02` | Nginx 1.31.3 | TLS 1.2 ALPN `h2` 建连与 GET | `200 OK`，body 一致 |
| `C-D1-03` | Nginx 1.31.3 | 明文 `h2c` prior-knowledge | `200 OK`，body 一致 |
| `C-D1-04` | Go `Framer` | 服务端发非法 preface / 非 H2 响应 | Client 报错关闭，无挂起 |
| `C-D2-01` | Nginx 1.31.3 | GET 小文件、HEAD、2 MiB 大文件（跨多帧与大窗口） | 全量 SHA-256 精确一致 |
| `C-D2-02` | Go `Framer` | 全双工 POST echo（1 MiB 双向交错流式收发） | 回显 SHA-256 精确一致 |
| `C-D2-03` | Go `Framer` | 服务端回 0 字节 `DATA` + `END_STREAM` | Client 正常结束 `read_body` |
| `C-D3-01` | Go `Framer` | 服务端使用 HPACK 动态表高频索引 + 动态调整表大小返回多流响应 | 全部响应头精确还原 |
| `C-D3-02` | Go `Framer` | 服务端响应头拆分为 `HEADERS` + 3 个 `CONTINUATION` + `PADDED` 帧 | Client 完整解码所有头 |
| `C-D3-03` | Go `Framer` | Client 发 200 个大请求头（触发客户端 `HEADERS` + `CONTINUATION`） | Go Server 完整解码并核对 |
| `C-D3-04` | Go `Framer` | 服务端返回超 `max_header_field_size` / `max_header_list_size` 响应头 | Client 拒绝（L1），L2 期望 `ENHANCE_YOUR_CALM` |
| `C-D3-05` | Go `Framer` | 服务端返回非法响应伪头（缺 `:status`、非法状态码、含请求伪头或大写头） | Client 拒绝该流/连接（L1），L2 期望 `PROTOCOL_ERROR` |
| `C-D4-01` | Go `Framer` | 服务端先发 `100` / `103` Informational，再发 `200` Final + body | `info_statuses == [100, 103]`，最终 `200` + body 一致 |
| `C-D4-02` | Go `Framer` | Client 发请求 Trailers + 接收服务端响应 Trailers（含无 body 纯 Trailers） | 双向 Trailers 完整一致 |
| `C-D4-03` | Go `Framer` | 经典 `CONNECT` 200 隧道双向读写 | 隧道数据回显一致 |
| `C-D4-04` | Go `Framer` | RFC 8441 Extended CONNECT（对端通告 `ENABLE_CONNECT_PROTOCOL=1` vs `0`） | `extended_connect_support` 准确反映 `Enabled`/`Disabled`，启用时双向通信成功 |
| `C-D5-01` | Go `Framer` | 服务端声明 `INITIAL_WINDOW_SIZE=128` 接收 Client 64 KiB POST 上传 | Client 严格按窗口分片发送、不超发、零死锁 |
| `C-D5-02` | Go `Framer` | Client 上传中途，服务端 `SETTINGS_INITIAL_WINDOW_SIZE` 将发窗口压成负值，延迟 50ms 后发 `WINDOW_UPDATE` 恢复 | 零报错、零死锁、上传数据 SHA-256 一致 |
| `C-D5-03` | Nginx 1.31.3 | Nginx `limit_rate` 限速发送 + Client 小 `initial_stream_recv_window=8192` | Client 正确补充 `WINDOW_UPDATE` 并完整接收 |
| `C-D5-04` | Go `Framer` | 服务端对连接或流发送 `WINDOW_UPDATE(0)` 或导致窗口溢出（`> 2^31 - 1`） | Client 拒绝（L1），L2 期望连接 `PROTOCOL_ERROR`/`FLOW_CONTROL_ERROR` 或流 `RST_STREAM` |
| `C-D6-01` | Nginx 1.31.3 | 单连接 32 并发流交错请求不同尺寸资源 | 0 失败、0 串流、SHA-256 全匹配 |
| `C-D6-02` | Go `Framer` | 服务端设 `MAX_CONCURRENT_STREAMS=2`，并发发 8 请求，中途动态扩容为 `6` | 全部 8 请求按 FIFO 顺利完成，无越界并发 |
| `C-D6-03` | Go `Framer` | 4 条并发流中：1 条被服务端 `RST_STREAM`，1 条由 Client `cancel()` | 其余 2 条流不受影响正常完成 |
| `C-D6-04` | Go `Framer` | 服务端主动发 `PING`，校验 Client 回复的 `PING ACK` opaque data | 8 字节一致 |
| `C-D6-05` | Go `Framer` | **连接池 `GOAWAY` 优雅排空**：对 2 条在途流发 `GOAWAY(last_stream_id=3, NO_ERROR)`，池内继续发 4 条新请求 | 在途 2 条流 100% 完成，新 4 条请求自动切新连接成功（`distinct_local_ports >= 2`） |
| `C-D6-06` | Nginx 1.31.3 | Nginx 配置 `keepalive_requests 4`，通过 `Http2ConnectionPoolCore` 连续发 12 请求 | 自动处理 Nginx 真实 `GOAWAY` 并重连，12/12 成功 |
| `C-D6-07` | Nginx 1.31.3 | 连接池 `idle_timeout` 回收 + `shutdown()`/`join()` | 退出后 `post_join_conn_total == 0`、`post_join_idle_total == 0` |
| `C-D7-01` | Go `Framer` | 服务端发 `SETTINGS(ENABLE_PUSH=1)` | Client 拒绝（L1），L2 期望 `GOAWAY(PROTOCOL_ERROR)` |
| `C-D7-02` | Go `Framer` | **ACK 前在途 `PUSH_PROMISE`**（携带 HPACK 动态表新增条目），随后正常流引用该动态表条目 | Client 解码并同步动态表、对 promised stream 发 `RST_STREAM(CANCEL)`、后续流正常解码返回 `200` |
| `C-D7-03` | Go `Framer` | **ACK 后收到 `PUSH_PROMISE`** | Client 拒绝（L1），L2 期望 `GOAWAY(PROTOCOL_ERROR)` |
| `C-D7-04` | Go `Framer` | 服务端发 `HEADERS` 后插 `PING` 再发 `CONTINUATION`；或发超 `MAX_FRAME_SIZE` 帧；或向未开流发 `DATA`/`HEADERS` | Client 安全拒绝（L1），L2 记录精确 `ErrorCode` |
| `C-D7-05` | Go `Framer` | 服务端发 `PRIORITY_UPDATE` 与未知帧后返回正常 `200` 响应 | Client 静默忽略，请求正常成功 |
| `C-D8-01` | Go `Framer` | 响应发到一半服务端突然 TCP RST / EOF | Client 在途协程全部快速报错返回，不死锁，`dangling_streams == 0` |

### 5.3 轴 C：HPACK 离线双向交叉

| Case ID | 语料来源 | 验证方向 | 预期 |
|---|---|---|---|
| `H-DEC-ALL` | `http2jp/hpack-test-case/*` 全部 story | 第三方编码 → `Http2HpackDecoder` | 全部 story 全部 header block 逐字段 100% 匹配 |
| `H-ENC-ALL` | 同上全部 header 序列 | `Http2HpackEncoder` → Go `x/net/http2/hpack` 解码 | 全部 story 全部 header block 逐字段 100% 无损还原 |

---

## 6. 量化 Metric 体系与门禁标准

每次运行由 `scripts/interop/http2_matrix.sh` 汇总生成 `metrics.json`，包含 **5 组 Metric**，明确区分 **硬门禁（Gate）** 与 **质量追踪（Track）**。

### 6.1 指标定义表

| 指标分组 | Metric 名称 | 计算公式 / 定义 | 目标与属性 |
|---|---|---|---|
| **M1. 协议合规** | `server_h2spec_pass_rate` | `h2spec_passed / (h2spec_total - h2spec_exempt)`（分别统计 TLS 与 h2c） | **= 100%**（Gate） |
| | `server_h2spec_exempt_count` | 实际命中 `http2_h2spec_exemptions.txt` 的条数 | 不可超过基线（Gate） |
| | `client_conformance_pass_rate` | 轴 B 中 D7/D3/D5 负向与合规用例通过率 | **= 100%**（Gate） |
| | `hpack_corpus_decode_rate` | `H-DEC-ALL` 通过 story 数 / 总 story 数 | **= 100%**（Gate） |
| | `hpack_encode_roundtrip_rate` | `H-ENC-ALL` 第三方解码一致 story 数 / 总 story 数 | **= 100%**（Gate） |
| **M2. 矩阵覆盖与通过率** | `matrix_server_pass_rate` | 轴 A 全部用例通过数 / 适用总数 | **= 100%**（Gate） |
| | `matrix_client_pass_rate` | 轴 B 全部用例通过数 / 适用总数 | **= 100%**（Gate） |
| | `domain_coverage` | D1–D8 在 `server` 与 `client` 两个方向的用例计数与通过数 | 每域 ≥ 1（Track） |
| **M3. 负向错误精度分级** | `negative_l1_safe_reject_rate` | 负向用例中“正确拒绝且无崩溃/无挂死/不误放行”占比 | **= 100%**（Gate） |
| | `negative_l2_exact_error_code_rate` | 负向用例中发出的 `GOAWAY`/`RST_STREAM` 错误码与 RFC 9113 期望完全一致的占比 | 记录基线，禁止退化（Track → 逐步提升） |
| **M4. 并发、流控与连接池** | `stream_integrity_mismatch_count` | 任意正常流的 status / headers / body SHA-256 / trailers 不一致次数 | **= 0**（Gate） |
| | `flow_control_stall_count` | D5 小窗口/负窗口恢复/慢消费用例中超时卡死次数 | **= 0**（Gate） |
| | `goaway_inflight_loss_count` | `GOAWAY` 优雅排空期间在途流（`stream_id <= last_stream_id`）失败次数 | **= 0**（Gate） |
| | `pool_failover_success_rate` | `GOAWAY` 后池内新请求自动切新连接并成功的比例 | **= 100%**（Gate） |
| **M5. 资源与稳定性** | `post_close_dangling_streams` | 所有用例探针退出时上报的残留流总数 | **= 0**（Gate） |
| | `post_close_open_conns` | 连接池 `join()` 完成后残留连接数 | **= 0**（Gate） |
| | `graceful_drain_max_ms` | `drain` / `idle_timeout` 用例的最大收敛耗时（ms） | 记录并设阈值防回归（Track） |
| | `sanitizer_error_count` | ASan / UBSan 构建跑次中捕获的内存/UB 报错数 | **= 0**（Gate，ASan 跑次） |

> **为什么要拆分 M3 的 L1 / L2？**  
> 在当前 `src/http/Http2Connection.cpp` 中，部分连接级错误通过 `raise_connection_error(Http2ErrorCode::...)` 排队发送精确 `GOAWAY` 后刷新关闭，另一些分支直接返回 `IoErr::Invalid` 进入关闭路径。将负向验证拆为 **L1（安全拒绝，硬门禁 100%）** 与 **L2（精确错误码匹配，记录基线防退化）**，既能在不改动核心库的前提下立刻把交叉验证跑起来，又能清晰量化后续协议细节打磨的收益。

### 6.2 `metrics.json` 输出 Schema

```json
{
  "schema_version": 1,
  "timestamp": "2026-12-02T22:00:00+08:00",
  "git_commit": "<sha>",
  "build_profile": "release|asan",
  "peers": {
    "h2spec": "v2.6.0",
    "curl": "8.23.0 (nghttp2/1.71.0)",
    "nginx": "1.31.3",
    "go": "go1.x (x/net/http2 v0.x)"
  },
  "summary": {
    "gate_passed": true,
    "total_cases": 65,
    "passed": 65,
    "failed": 0,
    "exempt": 4
  },
  "metrics": {
    "m1_conformance": {
      "server_h2spec_tls_pass_rate": 1.0,
      "server_h2spec_h2c_pass_rate": 1.0,
      "server_h2spec_exempt_count": 4,
      "client_conformance_pass_rate": 1.0,
      "hpack_corpus_decode_rate": 1.0,
      "hpack_encode_roundtrip_rate": 1.0
    },
    "m2_matrix": {
      "server_pass_rate": 1.0,
      "client_pass_rate": 1.0,
      "by_domain": {
        "D1": {"server_passed": 6, "server_total": 6, "client_passed": 4, "client_total": 4},
        "D2": {"server_passed": 4, "server_total": 4, "client_passed": 3, "client_total": 3}
      }
    },
    "m3_error_precision": {
      "negative_l1_safe_reject_rate": 1.0,
      "negative_l2_exact_error_code_rate": 0.92,
      "l2_mismatches": [
        {"case_id": "C-D7-04", "expected": "FRAME_SIZE_ERROR", "observed": "TCP_CLOSE_NO_GOAWAY"}
      ]
    },
    "m4_multiplex_pool": {
      "stream_integrity_mismatch_count": 0,
      "flow_control_stall_count": 0,
      "goaway_inflight_loss_count": 0,
      "pool_failover_success_rate": 1.0
    },
    "m5_hygiene": {
      "post_close_dangling_streams": 0,
      "post_close_open_conns": 0,
      "graceful_drain_max_ms": 120,
      "sanitizer_error_count": 0
    }
  },
  "cases": [
    {
      "id": "C-D6-05",
      "axis": "client",
      "peer": "go-framer",
      "domain": "D6",
      "status": "pass",
      "l1_ok": true,
      "l2_ok": true,
      "elapsed_ms": 68,
      "detail": "inflight=2/2 failover_ports=2"
    }
  ]
}
```

---

## 7. 命令行接口与使用方式

对齐 `scripts/interop/openssl_matrix.sh` 的交互习惯：

```bash
# 1. 一次性准备外部工具（h2spec / hpack-test-case / h2harness）并确认 Nginx
scripts/interop/prepare_http2_interop_tools.sh

# 2. 构建探针
cmake --build build --target http2_probe

# 3. 跑全量双向交叉验证并生成 metrics.json
scripts/interop/http2_matrix.sh \
  --probe build/example/http2_probe \
  --json temp/http2-interop-report.json

# 4. 常用过滤选项
scripts/interop/http2_matrix.sh --axis server --peer h2spec
scripts/interop/http2_matrix.sh --axis client --filter '^C-D5-'
scripts/interop/http2_matrix.sh --axis hpack
scripts/interop/http2_matrix.sh --keep --verbose
```

退出码约定：
- `0`：全部 Gate Metric 达标；
- `1`：任一 Gate Metric 未达标（打印失败用例明细与未达标 Gate 列表）；
- `2`：参数错误或依赖工具缺失。

---

## 8. 分阶段实施计划与验收标准

按“最快拿到高价值反馈”的顺序分 4 个独立可合入的阶段实施：

### Phase 1：基础设施 + Server `h2spec` + HPACK 双向（最高性价比体检）
- 交付物：
  - `scripts/interop/prepare_http2_interop_tools.sh`
  - `example/http2_probe.cpp`（先实现 `--mode server` 基础路由与 `--mode hpack`）
  - `scripts/interop/http2_harness/`（实现 `hpack-verify`）
  - `scripts/interop/http2_h2spec_exemptions.txt` + `scripts/interop/http2_matrix.sh` 骨架
- 验收：跑出首份 `h2spec`（TLS + h2c）与 `http2jp/hpack-test-case` 双向基线；确认所有豁免仅属于 2.2 未实现特性，暴露的真实协议问题建档记录。

### Phase 2：真实生态双向互通（`curl` / `h2load` / Nginx 1.31.3）
- 交付物：
  - `example/http2_probe.cpp` 补齐 `--mode client` 与 `--mode pool`
  - `http2_matrix.sh` 接入 `curl`、`h2load` 与临时配置驱动的 `temp/nginx-install/sbin/nginx`
- 验收：`S-D1-*`、`S-D2-*`、`C-D1-*`、`C-D2-01`、`C-D5-03`、`C-D6-01/06/07` 全部通过，`pool` 在 Nginx `keepalive_requests` 触发真实 `GOAWAY` 时实现无损切新连接。

### Phase 3：Go `Framer` 帧级双向剧本（补齐边界、流控与负向）
- 交付物：
  - `scripts/interop/http2_harness/internal/server_cases/`（覆盖 `C-D2`~`C-D8` 全部 Framer 剧本）
  - `scripts/interop/http2_harness/internal/client_cases/`（覆盖 `S-D3`~`S-D8` 全部 Framer 剧本）
  - `example/http2_probe.cpp` 补齐 1xx / Trailers / CONNECT / Extended CONNECT 路由与参数
- 验收：全量 8 大 Domain 在 Server 与 Client 双向均达到覆盖闭环，产出完整 L1/L2 错误精度基线。

### Phase 4：Metric 汇总门禁与 Sanitizer 验证
- 交付物：
  - `http2_matrix.sh` 完整输出符合 6.2 Schema 的 `metrics.json` 及 Gate 判定逻辑
  - 验证在 ASan/UBSan 构建目录（如 `build-asan`）下跑通全矩阵，`sanitizer_error_count == 0`、`post_close_dangling_streams == 0`
- 验收：单命令可复现全矩阵并产出稳定报告，可直接作为发布前或 HTTP/2 改动后的回归门禁。
