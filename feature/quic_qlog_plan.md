# `fiber-gateway-cpp` 增加 QLog 可观测性可执行计划

> 编写日期：2026-12-02  
> 适用分支：`feat/quic-qlog`（基于 `master` `e65dd91a`）  
> 规范依据：IETF QUIC 工作组草案 `draft-ietf-quic-qlog-main-schema`、`draft-ietf-quic-qlog-quic-events`、`draft-ietf-quic-qlog-h3-events` + RFC 7464（JSON Text Sequences）

---

## 1. 背景、目标与设计边界

### 1.1 解决的实际问题

1. **压测疑难问题排障**：如 [lite_nginx_nginx_single_host_http3_rebenchmark_report.md](lite_nginx_nginx_single_host_http3_rebenchmark_report.md) 记录的 GET 1 KiB p99 28ms 尾延迟台阶、proxy POST warmup 边界停顿，仅靠外部抓包无法看到端点的 `cwnd`、pacer 令牌、ACK 延迟计时器、PTO、流控窗口和 HTTP/3 帧时间线。
2. **跨实现互操作排障**：配合 `quic-interop-runner` 的 `QLOGDIR` 环境变量输出 `.sqlog`，直接导入 [qvis](https://qvis.quictools.info/) 或 Wireshark 做 Sequence / Congestion / Multiplexing 可视化分析。

### 1.2 核心设计约束（对齐 `AGENTS.md`）

- **关闭零成本**：新增 CMake 选项 `FIBER_ENABLE_QLOG`（默认 `OFF`）。关闭时所有埋点在编译期完全剔除，`sizeof(QuicConnection)` 和热路径指令数零变化。
- **开启低开销**：编译开启但未对连接启用 QLog 时，仅在 `QuicConnection` 上保留一个 `QuicQlogTrace *qlog_ = nullptr;`（8 字节）做单次判空，无虚函数、无 `std::function`。
- **热路径零动态分配抖动**：复用仓库已有的无异常流式 JSON 编码器 [JsonEncode.h](../include/fiber/common/json/JsonEncode.h)（`fiber::json::Generator` + `OutputSink`），配合每连接复用的固定栈/成员格式化缓冲区，单条事件编码零 `malloc`/`std::string` 临时分配。
- **绝不阻塞 `EventLoop` 线程**：核心库只定义抽象 `QuicQlogSink`；压测/生产高并发落盘通过定长有界队列交由独立写线程异步刷盘，队列满直接丢弃并计 `dropped_events`，宁丢日志不拖慢收发。
- **不引入 `<openssl/ssl.h>` 与 C++ 异常**：全路径 `noexcept`，保持 `scripts/check_ssl_free.sh` 和 `./run_tidy.sh` 绿灯。
- **绝不记录敏感明文**：`security:key_updated` 只记录 key type 与 generation，严禁输出 secret/key/IV 明文。

### 1.3 非目标

- 本计划不包含独立的可视化前端（直接复用 `qvis` 与 Wireshark）；
- 本计划不引入第三方 JSON 库（完全复用 `fiber::json::Generator`）；
- 本计划不在 `fiber_lib` 内硬编码环境变量读取（`QLOGDIR` 等环境变量由应用/测试/interop 入口解析并显式注入）。

---

## 2. 规范版本与文件格式选型

| 项 | 选型 | 理由 |
|---|---|---|
| **序列化格式** | **JSON-SEQ（RFC 7464）**，每条记录 `0x1E` 开头、`\n` 结尾 | 天然流式追加；进程异常退出或强杀时已刷盘的前缀依然完整合法，无需尾括弧修复 |
| **文件后缀与命名** | `<qlog_dir>/<odcid_hex>_<server\|client>.sqlog` | 直接符合 `quic-interop-runner` 与 `qvis` 的默认识别约定 |
| **Schema 版本** | `qlog_format: "JSON-SEQ"`，`qlog_version: "0.3"` | 当前 `qvis`（Sequence / Congestion / Multiplexing / Packetization）和 Wireshark 兼容性最稳定 |
| **时间戳格式** | `time_format: "relative"`，以连接创建时 `EventLoop::current().now()` 为 `reference_time` 基准，每条事件记录相对毫秒（浮点精度到微秒，如 `12.345`） | 复用事件循环缓存单调时钟，**热路径不额外触发 `clock_gettime`**；且避免 NTP 校时跳变导致时间倒退 |

单条文件头（首条记录）示例：

```json
{"qlog_format":"JSON-SEQ","qlog_version":"0.3","trace":{"vantage_point":{"name":"fiber","type":"server"},"common_fields":{"ODCID":"0102030405060708","protocol_type":["QUIC","HTTP3"],"time_format":"relative"}}}
```

后续事件记录示例：

```json
{"time":1.245,"name":"quic:packet_sent","data":{"header":{"packet_type":"1RTT","packet_number":12},"raw":{"length":1232},"frames":[{"frame_type":"stream","stream_id":0,"offset":0,"fin":true,"raw":{"length":1180}}]}}
```

---

## 3. 总体架构与核心数据结构

### 3.1 模块分层与新增文件

```text
include/fiber/quic/
├── QuicQlog.h               # 公开接口：QuicQlogSink、QuicQlogFactory、QuicQlogOptions、QuicQlogTrace
└── QuicQlogFileSink.h       # 开箱即用的缓冲文件 Sink（同步缓冲版 + 可选异步写线程版）

src/quic/
├── QuicQlog.cpp             # QuicQlogTrace 事件序列化实现（基于 fiber::json::Generator）
└── QuicQlogFileSink.cpp     # 文件创建（ODCID 命名）、缓冲写与刷盘、drop 计数

tests/
└── QuicQlogTest.cpp         # 内存 Sink + JsonParse 校验 + 端到端握手/收发/丢包/KeyUpdate 回归
```

> CMake 集成：在根目录 [CMakeLists.txt](../CMakeLists.txt) 增加 `option(FIBER_ENABLE_QLOG "Enable QUIC/HTTP3 QLog event tracing" OFF)`，导出 `FIBER_ENABLE_QLOG=$<BOOL:${FIBER_ENABLE_QLOG}>` 宏；当 `FIBER_ENABLE_QLOG=OFF` 时可保留极简空内联桩或通过编译期宏 `FIBER_QLOG_ENABLED(conn)` 短路，确保所有调用点零代码膨胀且始终通过编译检查（避免 OFF 模式下埋点代码腐烂）。

### 3.2 关键接口设计（遵循仓库 `Ops` 风格）

```cpp
namespace fiber::quic {

// 底层字节输出抽象：单连接独占，仅在所属 EventLoop 线程调用（非跨线程）。
struct QuicQlogSinkOps {
    // 写入一条完整的 JSON-SEQ 记录（已包含前导 0x1E 与尾随 '\n'）。
    // 返回 false 表示背压/丢弃，调用方计入 dropped_events，不影响协议流程。
    bool (*write_record)(void *ctx, const char *data, std::size_t len) noexcept = nullptr;
    void (*flush)(void *ctx) noexcept = nullptr;
    void (*destroy)(void *ctx) noexcept = nullptr;
};

struct QuicQlogSink {
    void *ctx = nullptr;
    const QuicQlogSinkOps *ops = nullptr;
    [[nodiscard]] bool valid() const noexcept { return ops != nullptr && ops->write_record != nullptr; }
};

// Endpoint 级按需创建钩子：支持按采样率、对端地址、ODCID 决定是否开启。
struct QuicQlogFactory {
    void *ctx = nullptr;
    QuicQlogSink (*open_connection)(void *ctx, QuicConnectionRole role,
                                    const QuicConnectionId &odcid,
                                    const net::SocketAddress &remote_addr,
                                    std::uint32_t version) noexcept = nullptr;
};

} // namespace fiber::quic
```

### 3.3 单事件零分配编码实现要点

- `QuicQlogTrace` 内部持有一个固定缓冲 `BufferSink`（例如 `std::array<char, 8192>`）和一个复用成员 `fiber::json::Generator gen_`（每次事件前调用 `gen_.clear()`，避免每事件重建 `indent_string_`）。
- 单条事件编码流程：
  1. 向 `BufferSink` 写入首字节 `0x1E`；
  2. `gen_.clear()` -> `map_open()` -> 写 `time`、`name`、`data` -> `map_close()`；
  3. 写入尾字节 `'\n'`；
  4. 调用 `sink_.ops->write_record(sink_.ctx, buf, len)`；
  5. 若单条记录超过 8 KiB（如极端多 ACK range 或大量小帧聚合包），截断 frames 数组并加 `"frames_truncated": true` 或直接跳过当前记录计入 `dropped_events`，**永不动态扩容、永不抛异常**。
- **整数范围注意**：`fiber::json::Generator::integer(int64_t)` 接受有符号 64 位整数。QUIC varint 上限为 `2^62 - 1`（`< INT64_MAX`），绝大多数 `stream_id` / `packet_number` / `offset` / `length` / `error_code` 均安全落在 `int64_t` 范围内；对可能超过 `INT64_MAX` 的 `uint64_t`（如应用自定义 64 位错误码），可补充 `Generator::uinteger(uint64_t)` 或先转十进制安全写入。

### 3.4 `recovery:metrics_updated` 增量去重

RFC/QLog 草案明确要求 `recovery:metrics_updated` **只输出自上次以来发生变化的字段**，否则高频收发时日志体积会膨胀 5~10 倍。在 `QuicQlogTrace` 内维护一个轻量快照：

```cpp
struct RecoveryMetricsSnapshot {
    std::int64_t min_rtt_us = -1;
    std::int64_t smoothed_rtt_us = -1;
    std::int64_t rtt_variance_us = -1;
    std::int64_t latest_rtt_us = -1;
    std::size_t cwnd = 0;
    std::size_t bytes_in_flight = 0;
    std::size_t ssthresh = 0;
    std::uint64_t pacing_rate = 0;
    std::uint32_t pto_count = 0;
    bool initialized = false;
};
```

仅当至少一个字段变化时才发射事件，且只序列化变化的键。

---

## 4. 分阶段实施计划

### Phase 1：QLog 核心基础设施与单测（不改协议热路径）

**任务清单**：
1. 在根目录 [CMakeLists.txt](../CMakeLists.txt) 增加 `FIBER_ENABLE_QLOG` 选项与编译定义；
2. 若需要支持无符号 64 位整数输出，在 [JsonEncode.h](../include/fiber/common/json/JsonEncode.h) / [JsonEncode.cpp](../src/common/json/JsonEncode.cpp) 补充 `Generator::uinteger(std::uint64_t)` 及对应单测；
3. 新增 `include/fiber/quic/QuicQlog.h`、`src/quic/QuicQlog.cpp`：
   - 实现 `QuicQlogSink`、`QuicQlogFactory`、`QuicQlogTrace`；
   - 实现 trace header 输出（`JSON-SEQ` / `0.3` / `ODCID` / `vantage_point`）；
   - 实现全部 Phase 2 所需的强类型 `emit_*()` 方法与 `RecoveryMetricsSnapshot` 增量去重；
4. 新增 `include/fiber/quic/QuicQlogFileSink.h`、`src/quic/QuicQlogFileSink.cpp`：
   - 实现单连接缓冲文件 Sink（64 KiB 用户态缓冲，满块或析构 `flush()` 写出）；
   - 提供 `QuicQlogDirectoryFactory`（按 `<dir>/<odcid_hex>_<role>.sqlog` 创建文件，支持采样率 `sample_rate` 与最大同时打开 trace 数上限防止 FD 耗尽）；
5. 新增 `tests/QuicQlogTest.cpp` 并注册到 `CMakeLists.txt`：
   - 使用内存 Sink 校验每条记录以 `0x1E` 开头、`\n` 结尾，且能被 [JsonParse.h](../include/fiber/common/json/JsonParse.h) 完整解析；
   - 校验增量 `metrics_updated` 去重、超长事件截断与 `dropped_events` 计数、文件 Sink 落盘与命名。

**Phase 1 验收**：
- `FIBER_ENABLE_QLOG=ON` 和 `FIBER_ENABLE_QLOG=OFF` 两种配置均构建通过；
- `ctest --test-dir build -R 'QuicQlog|Json'` 100% 通过；
- `./run_tidy.sh` 零警告、`scripts/check_ssl_free.sh` 通过。

---

### Phase 2：QUIC 传输与恢复核心事件埋点（14 个高价值事件）

**核心原则**：将 `QuicQlogTrace *qlog_` 挂在 `QuicConnection` 上（生命周期与连接一致：连接初始化/收到首包确立 ODCID 后打开，连接关闭/析构时自动 `emit_connection_closed()` + `flush()` + `destroy()`）。

**埋点清单（精确到文件与函数）**：

| # | QLog 事件名 | 埋点文件与函数 | 关键字段与实现注意点 |
|---|---|---|---|
| 1 | `quic:connection_started` | [QuicConnection.cpp](../src/quic/QuicConnection.cpp) 构造 / `connect()` | `src/dst IP+port`、`quic_version`、`ODCID` |
| 2 | `quic:connection_state_updated` | [QuicConnection.cpp](../src/quic/QuicConnection.cpp) 状态迁移统一入口 | `old` -> `new`（`attempted/handshake_started/handshake_complete/handshake_confirmed/closing/draining/closed`） |
| 3 | `quic:connection_closed` | [QuicConnection.cpp](../src/quic/QuicConnection.cpp) `close*()` / `begin_draining()` / `mark_closed()` | `owner`（local/remote）、`connection_code` / `application_code`、`trigger`（`idle_timeout`/`stateless_reset`/`error`/`clean`） |
| 4 | `quic:parameters_set` | [QuicConnection.cpp](../src/quic/QuicConnection.cpp) 本地参数组装 & `apply_peer_transport_params()` | `owner`（local/remote）、`initial_max_data`、`initial_max_streams_*`、`max_idle_timeout`、`max_udp_payload_size`、`ack_delay_exponent`、`max_ack_delay` |
| 5 | `quic:packet_sent` | [QuicUdpEndpoint.cpp](../src/quic/QuicUdpEndpoint.cpp#L2550) **`commit_send_datagram()`** | **必须放在 `commit_send_datagram()` 内**（在 `space.sending_frames.pop_front()` 与 `release_frame()` 之间读取 `QuicOutputFrame` 摘要），天然零额外元数据且**绝不记录被 `rollback_send_datagram()` 回滚的幽灵包**；记录 `packet_type`、`packet_number`、`raw.length`、frames 列表（ACK/STREAM/CRYPTO/MAX_DATA/MAX_STREAM_DATA/PING/PATH_*/CONNECTION_CLOSE/PADDING） |
| 6 | `quic:packet_received` | [QuicPacketProcessor.cpp](../src/quic/QuicPacketProcessor.cpp) 解密成功与帧解析后 | `packet_type`、`packet_number`、`raw.length`、已解码的帧摘要列表（在帧解析循环中同步追加到临时固定数组，零堆分配） |
| 7 | `quic:packet_dropped` | [QuicPacketProcessor.cpp](../src/quic/QuicPacketProcessor.cpp) & [QuicUdpEndpoint.cpp](../src/quic/QuicUdpEndpoint.cpp) | 记录丢弃触发原因 `trigger`（`key_unavailable`、`payload_decrypt_error`、`header_parse_error`、`unexpected_packet`、`dos_prevention`、`retained_storage_limit`、`unknown`） |
| 8 | `recovery:metrics_updated` | [QuicUdpEndpoint.cpp](../src/quic/QuicUdpEndpoint.cpp)（发包后）、[QuicAckHandler.cpp](../src/quic/QuicAckHandler.cpp)（收 ACK 后）、[QuicLossRecovery.cpp](../src/quic/QuicLossRecovery.cpp)（丢包/PTO 后） | 统一调用 `conn.qlog()->maybe_emit_recovery_metrics(conn.rtt(), conn.congestion(), conn.pacer(), conn.pto_count())`，内部自动做增量 diff |
| 9 | `recovery:packet_lost` | [QuicLossRecovery.cpp](../src/quic/QuicLossRecovery.cpp) `quic_detect_lost()` | `header.packet_type`、`header.packet_number`、`trigger`（`reordering_threshold` / `time_threshold`） |
| 10 | `recovery:loss_timer_updated` | [QuicConnection.cpp](../src/quic/QuicConnection.cpp) `arm_loss_detection_timer()` / `cancel_loss_detection_timer()` / 超时触发 | `event_type`（`set`/`expired`/`cancelled`）、`timer_type`（`ack`/`pto`）、`packet_number_space`、`delta` |
| 11 | `recovery:congestion_state_updated` | [QuicCongestion.cpp](../src/quic/QuicCongestion.cpp) | `slow_start` / `congestion_avoidance` / `recovery` / `persistent_congestion` 切换点 |
| 12 | `security:key_updated` | [QuicTlsSession.cpp](../src/quic/QuicTlsSession.cpp) & [QuicConnection.cpp](../src/quic/QuicConnection.cpp)（Initial / Early / Handshake / 1-RTT / KeyUpdate） | `key_type`、`generation`、`trigger`（`tls`/`remote_update`/`local_update`），**严禁输出密钥字节** |
| 13 | `security:key_discarded` | [QuicConnection.cpp](../src/quic/QuicConnection.cpp) `discard_level()` / `discard_previous_application_read()` | `key_type`、`generation`、`trigger`（`tls`/`remote_update`/`local_update`） |
| 14 | `quic:version_information` | [QuicConnection.cpp](../src/quic/QuicConnection.cpp) `transition_version()` / `handle_version_negotiation()` | 记录 v1/v2 兼容版本协商与 VN 过程 |

**Phase 2 验收**：
- 在 `tests/QuicQlogTest.cpp` 新增端到端测试：驱动本地 Client/Server 完成 1-RTT 握手、双向流数据收发、注入丢包触发 PTO/重传、触发 Key Update、优雅关闭；
- 校验生成的 `.sqlog` 覆盖上述全部关键事件、时间戳单调不减、`packet_sent` 与 `packet_received` 序号闭环；
- 导出 `.sqlog` 手工拖入 `qvis` 验证 **Sequence Diagram** 与 **Congestion Graph** 正常渲染。

---

### Phase 3：路径/流状态与 HTTP/3 事件扩展

在 Phase 2 稳定后，按需补齐以下事件，打通从 UDP 包到 HTTP/3 请求的完整时间线（对排查 proxy POST 停顿尤其关键）：

| 类别 | QLog 事件名 | 埋点文件 | 关键信息 |
|---|---|---|---|
| **CID 与路径** | `quic:connection_id_updated` | [QuicConnection.cpp](../src/quic/QuicConnection.cpp)、[QuicUdpEndpoint.cpp](../src/quic/QuicUdpEndpoint.cpp) | `owner`、`sequence_number`、CID 签发/轮换/退役 |
| **PMTU / ECN** | `quic:mtu_updated`、`quic:path_assigned` | [QuicPathManager.cpp](../src/quic/QuicPathManager.cpp) | `old`/`new` MTU、path validation 成功/失败 |
| **QUIC 流** | `quic:stream_state_updated` | [QuicStream.cpp](../src/quic/QuicStream.cpp) | `stream_id`、`stream_type`、send/recv 状态机切换（含 FIN / RESET / STOP_SENDING） |
| **HTTP/3 配置** | `http:parameters_set` | [Http3ControlStreams.cpp](../src/http/Http3ControlStreams.cpp) | `owner`（local/remote）、`max_field_section_size`、`qpack_max_table_capacity`、`enable_connect_protocol` |
| **HTTP/3 帧** | `http:frame_created`、`http:frame_parsed` | [Http3FrameWriter.cpp](../src/http/Http3FrameWriter.cpp)、[Http3ControlStreams.cpp](../src/http/Http3ControlStreams.cpp)、[ServerHttp3Request.cpp](../src/http/ServerHttp3Request.cpp)、[ClientHttp3Request.cpp](../src/http/ClientHttp3Request.cpp) | `stream_id`、`frame.frame_type`（`headers`/`data`/`settings`/`goaway`）、`length`（**不记录请求体/敏感头明文，保护隐私与体积**） |

---

### Phase 4：异步写线程 Sink、应用接入与性能回归

1. **异步后台写线程 Sink（面向压测与生产采样）**：
   - 在 `QuicQlogFileSink` 中增加 `QuicQlogAsyncWriter`（单后台线程 + 每 worker 或全局有界无锁/低争用区块队列 + 丢弃计数器）；
   - `EventLoop` 线程只把 16 KiB 填满的缓冲块指针投递给后台线程，彻底隔离磁盘 `write()` / page-cache 抖动；
   - 进程退出或析构时 drain 队列并 `fsync`/关闭所有打开的 `.sqlog` 文件。
2. **接入配置透出**：
   - `QuicUdpEndpoint::EndpointOptions` 增加可选 `QuicQlogFactory qlog{};`；
   - `example/http3_benchmark_server.cpp` / `example/http3_benchmark_client.cpp` 增加 `--qlog-dir <path>` CLI 参数（可直接用于复现并分析 28ms 尾延迟）；
   - `apps/lite_nginx` 可选配置项 `quic_qlog_dir` / `quic_qlog_sample_rate`（默认关闭）；
   - 未来 `tests/interop/` 直接将 `QLOGDIR` 环境变量绑定到 `QuicQlogDirectoryFactory`。
3. **对象体积与性能回归门禁**：
   - 在 `tests/QuicQlogTest.cpp` 断言：`FIBER_ENABLE_QLOG=OFF` 时 `sizeof(QuicConnection)` 不变；`FIBER_ENABLE_QLOG=ON` 时增幅不超过 16 字节（仅一个指针）；
   - 跑 `http3_benchmark_server` + `http3_benchmark_client` 对比 `QLOG=OFF`、`QLOG=ON(未挂载 sink)`、`QLOG=ON(挂载异步 sink)` 三档吞吐与 p99 延迟，记录基线数据。

---

## 5. 关键避坑清单

1. **发包不要埋在 `build_send_datagram()`**：`QuicSendScheduler` 采用“批量构建 -> `sendmmsg` -> 仅 commit 已发送前缀 + 逆序 rollback 未发送后缀”的事务模型，只有在 `commit_send_datagram()` 中才能确定包真的进入了内核发送队列。
2. **注意 `GSO` 聚合包**：`QuicSendScheduler` 会将同一连接的多个等长 1-RTT `QuicSendDatagram` 合并为一次 `sendmsg(UDP_SEGMENT)`，但 `commit_send_datagram()` 仍按单个 `QuicSendDatagram` 循环调用，因此每个 QUIC 包依然会准确触发各自一条 `quic:packet_sent`，不会漏记。
3. **防止连接异常析构漏刷盘**：连接超时、Stateless Reset 或 endpoint `shutdown()` 时，必须在 `QuicConnection::~QuicConnection()`（或 detach 时）保证调用 `qlog_->flush_and_close()`，避免最后决定性的 `connection_closed` / `packet_lost` 留在内存缓冲里没落盘。
4. **避免递归触发或重入**：`QuicQlogSink::write_record()` 必须严禁回调 `QuicConnection` 或驱动 `EventLoop`，只做纯内存拷贝/缓冲刷出。
5. **防止生产 FD 与磁盘打爆**：`QuicQlogDirectoryFactory` 必须内置 `max_active_traces`（例如默认 64）和 `max_bytes_per_trace`（例如默认 64 MiB）硬上限，超限自动停止写入该连接并计数，禁止网络流量无限放大磁盘占用。

---

## 6. 验证与交付门禁

```bash
# 1. 默认关闭模式（验证零侵入）
cmake -S . -B build -DFIBER_ENABLE_QLOG=OFF
cmake --build build --target fiber_tests -j"$(nproc)"
ctest --test-dir build -R 'Quic|Http3|ssl_free' --output-on-failure

# 2. 开启 QLog 模式（验证功能、单测、格式化与 clang-tidy）
cmake -S . -B build-qlog -DFIBER_ENABLE_QLOG=ON
cmake --build build-qlog --target fiber_tests http3_benchmark_server http3_benchmark_client -j"$(nproc)"
ctest --test-dir build-qlog -R 'QuicQlog|Quic|Http3|Json|ssl_free' --output-on-failure
./format_code.sh
./run_tidy.sh -p build-qlog
```

每个 Phase 完成后按阶段提交独立 commit（遵循 Conventional Commits，如 `feat(quic): add qlog core trace and json-seq file sink`、`feat(quic): instrument core transport and recovery qlog events`），确保每一步可独立验证与回滚。
