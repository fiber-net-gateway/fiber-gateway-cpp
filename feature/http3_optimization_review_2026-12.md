# HTTP/3 子系统深度审查与优化建议报告

- **审查日期**：2026-12-27
- **审查范围**：`include/fiber/http/*Http3*`（13 个公开头文件）、`include/fiber/http/endpoint/Http3Endpoint.h`、`src/http/*Http3*`（24 个内部头与源文件）、`src/http/endpoint/Http3Endpoint.cpp`，共 39 个文件 **8,772 行代码**，以及直接交互的 `HttpHeaders`、`HttpExchange`、`Http2HeaderDecodeUtil`、`TlsAlpn`、`QuicStream` 与 `QuicUdpEndpoint` 边界逻辑
- **审查方式**：基于当前代码库从零进行的一阶源码审查、编译期 `sizeof`/`alignof` 与 Clang `-fdump-record-layouts` 实测、以及 Release (`-O3`) 二进制协程帧体积实测
- **审查维度**：正确性与协议合规性（RFC 9114 / RFC 9204 / RFC 9220）、成员变量生命周期与所有权、CPU 热路径性能、内存占用与结构体布局
- **状态更新**：2026-12-29（P0 1.1–1.8、P1 2.1–2.3、P1 3.1–3.4、P2 3.5、P2 4.1–4.2 已修复/落地并补充回归单测；其余各项待后续落地，下文逐项标注状态）

---

## 0. 核心数据结构与协程帧实测基线总览

### 0.1 编译期结构体布局实测（x86_64 Linux，C++23，Clang 22）

| 类型 | 实测 `sizeof`（QLOG=0 / QLOG=1） | 对齐 | 关键内存构成与主要冗余 |
| --- | ---: | ---: | --- |
| `Http3ServerConnection` | **6,440 B** / 6,448 B | 8 | `QuicConnection` (5,976 B) + `Http3ControlStreams` (168 B) + `QuicLocalStreamGate` (56 B，服务端全生命周期仅建 1 条本地控制流) + 3×`LocalWaitGroup` (72 B) + `TimerEntry` (56 B) + `handler_` `shared_ptr` (16 B) + `live_server_requests_`（与 `server_request_group_.count_` 重复，8 B）+ `state_`/`cleanup_started_` **14 B padding** |
| `Http3ClientConnection` | **6,496 B** / 6,504 B | 8 | `QuicConnection` (5,976 B) + `Http3ControlStreams` (168 B) + `QuicLocalStreamGate` (56 B) + 2×`std::string` (`server_name_`/`verify_name_`, 64 B + 堆分配) + 握手期字段 40 B（含 **13 B padding**）+ 4 个与 `client_.options()` 重复的配置副本 (32 B，含 **4 B padding**) + `state_`/`peer_goaway_received_` **14 B padding** |
| `ServerHttp3Request` | **1,240 B** / 1,240 B | 8 | `HttpExchange` (624 B，含 96 B 仅 H1 使用的 `header_bufs_`/`trailer_bufs_` 与 8 B 空基类碰撞) + `QuicStream` (320 B) + `IoBufChain` (48 B) + `Http3FrameHeaderParser` (72 B，含 32 B 死 `error_` 字段) + 重复配置与 `handler_`/`handler_owner_` (56 B) + 重复 `response_content_length_` (8 B) + 死成员 `handler_done_` (1 B) + **12 B padding** |
| `ClientHttp3Request` | **736 B** / 736 B | 8 | `QuicStream` (320 B) + `Http3FrameHeaderParser` (72 B) + 常驻 `Http3QpackDecoder` (72 B，长期持堆 `scratch_`) + 仅头解码期有效的 64 B 字段（`pending_name_`/`pending_name_hash_`/`current_head_` 等）+ `IoBufChain` (48 B) + `Http3ClientRequestEntry` (48 B) |
| `Http3ControlStreams` | **168 B** / 168 B | 8 | `local_settings_` (32 B) + `peer_settings_` (32 B) + `Ops` 按值拷贝 (24 B，可改 `const Ops &` 省 16 B) + `peer_reader_group_` (24 B) + `peer_readers_` (16 B) + 3×引用/指针 (24 B) + `local_control_stream_` (8 B) |
| `Http3ControlStreamDecoder` | **272 B** / 272 B | 8 | 4 个**完全互斥**的子解析器并列存放：`frame_header_parser_` (72 B) + `settings_parser_` (88 B) + `varint_parser_` (40 B) + `skip_parser_` (32 B) = **232 B**，改 `union` + 去死字段可压至 **≤112 B** |
| `Http3FrameHeaderParser` | **72 B** / 72 B | 8 | 内嵌 `Http3VarintParser` (32 B，含从未写入的 16 B `error_`) + `Http3FrameHeader` (16 B) + 从未写入的 16 B `error_` + `State` (1 B + 7 B pad)；去死字段可压至 **32–40 B** |
| `Http3VarintParser` | **32 B** / 32 B | 8 | `value_` (8 B) + **从未写入的 `error_` (16 B)** + 3 字节状态；去死字段后 **16 B** |
| `Http3QpackDecoder` | **72 B** / 72 B | 8 | `scratch_` + `integer_prefix_max_`（8 B 冗余，仅解析首字节时为局部常量掩码）+ `integer_shift_` 后 3 B pad + 尾部 4 B pad；整理后 **56 B** |
| `Http3QpackEncoder` / `IoBufWriter` | **64 B** / **152 B** | 8 | `IoBufWriter` 含 `IoBufChain` (48 B) + `Http3QpackEncoder` (64 B) + 40 B 状态；默认 `chunk_size = 512` 叠 16 B 控制块 = 528 B 跨入更大分配器尺寸类 |
| `Http3Client` | **168 B** / 168 B | 8 | `Options` (112 B) + `TlsAlpnList alpn_` (48 B + 2 个 `std::vector` 堆分配，仅存固定字面量 `"h3"`) |
| `Http3Endpoint` | **680 B** / 680 B | 8 | `Options` (464 B) + `TlsServerParam` (80 B) + `handler_` (16 B) + 2×`std::vector` (48 B) |

### 0.2 Release (`-O3`) 关键协程帧分配体积实测

通过反汇编 `build-bench-openresty/apps/lite_nginx` 与 `build-bench-openresty/example/http3_benchmark_client`（`CMAKE_BUILD_TYPE=Release`）中各协程入口对 `operator new` 的参数实测：

| 协程函数 | Release 帧大小 | 生命周期特征与主要问题 |
| --- | ---: | --- |
| `Http3ControlStreams::run_peer_uni_stream` | **512 B** (`0x200`) + 48 B `SpawnTask` | **每条 HTTP/3 连接常驻最多 3 个**（Control / QPACK Encoder / QPACK Decoder = **1,536 B/连接**，外加 4×320 B `QuicStream` = **2,816 B/连接** 额外堆开销）；三个 `switch` 分支共用单一巨型协程帧 |
| `ServerHttp3Request::run_read_loop` | **720 B** (`0x2d0`) + 48 B `SpawnTask` | `parse_request_header` / `parse_header_block` 内联入该帧，导致解析器状态在整个业务 handler 执行期间常驻堆帧 |
| `ServerHttp3Request::read_body` | **672 B** (`0x2a0`) | Trailers 的 `parse_header_block` / `HeaderBlockParser` 内联导致每次读 body 协程帧高达 672 B |
| `ServerHttp3Request::send_header` | **312 B** (`0x138`) | 无 `try_write` 同步快路径，每次响应头必分配此帧 + `QuicStream::write` 帧 |
| `ServerHttp3Request::write_all` | **184 B** (`0xb8`) | 每次响应体块分配此帧 + `QuicStream::write` 帧 |
| `ClientHttp3Exchange::send_request_header` / `read_body` | **192 B** (`0xc0`) | **纯透传包装协程**，在 `ClientHttp3Request` 协程外额外叠加一层 192 B 堆帧分配 |
| `ClientHttp3Request::read_body` | **424 B** (`0x1a8`) | 每次 `read_body` 分配此帧 + `read_more_input` + `QuicStream::read` |
| `ClientHttp3Request::send_request_header` / `read_header` / `write_all` | **288 B** / **256 B** / **184 B** | 与 `ClientHttp3Exchange` 及 `write_frame` / `write_data_frame_header` 形成 4–5 层嵌套协程 |

### 0.3 全局问题优先级总览

| 优先级 | 类别 | 核心问题摘要 |
| --- | --- | --- |
| **P0** | 正确性 / 死锁 | ~~`ClientHttp3Request::read_body()` 填满 `max_bytes` 前阻塞不返回（破坏 SSE/流式/隧道响应）~~**[已修复，`886a1229`]**；~~`Http3ServerConnection::destroy_connection()` 在建连注册失败路径未取消 `local_stream_gate_` 导致永久泄漏与服务停机死锁~~**[已修复，`bc300d9d`]** |
| **P0** | 协议安全 / 合规 | ~~`ServerHttp3Request` 全程未校验 `Content-Length` 与实际接收体字节数一致（RFC 9114 §4.1.2）~~**[已修复，`18e2e8a2`]**；~~连接级错误仅关单流未关连接且双端漏拒 HTTP/2 保留帧 `0x02/0x06/0x08/0x09`~~**[已修复，`a721c88c`]**；~~单向流未收类型前关闭/重置误撕毁整连接（违反 RFC 9114 §6.2）~~**[已修复，`db54a760`]**；~~服务端误拒合法 header token 字符（`_`/`.`/`+` 等）且漏拒 `proxy-connection` / Trailers 连接头~~**[已修复，`6935eece`]** |
| **P0** | 超时 / 异常安全 | ~~`ClientHttp3Request` 读路径与 `ServerHttp3Request` 写路径循环未换算总 `deadline`，慢速对端可无限绕过超时~~**[已修复，`7c8fbf4c`]**；~~`Http3ClientConnection`/`Http3Client`/`Http3Endpoint` 在 `noexcept` 函数内调用可抛 `std::bad_alloc` 的 STL 分配~~**[已修复，`d26ab9ba`]**；`HeaderField::lowcase_view()` 存在潜在空指针解引用风险 |
| **P1** | 生命周期 / 内存滞留 | ~~服务端 `create_connection` 握手前即 `start()` 提前建协程/流/定时器~~**[已修复，`bfd09f37`]**；~~`ServerHttp3Request` handler 结束后等待 QUIC 交付尾包期间滞留 `inbound_buf_`（最高 128 KiB）与 `exchange_.pool_`~~**[已修复，`bfd09f37`]**；~~丢弃未完成 `ClientHttp3Exchange` 留悬垂 `pool_` 并阻塞 `graceful_shutdown` 3s~~**[已修复，`33c45959`]**；~~服务端默认 `initial_max_streams_uni = 128` 存在单包 110 KiB 放大风险~~**[已修复，`1a0a0c24`]** |
| **P1** | CPU 热路径 | ~~`Http3QpackDecoder::parse_string_data` 对所有字面量头部强制 `new[]` + `memcpy`（零拷贝快路径缺失且线性增长重分配）~~**[已落地，`7d9c9ac8`]**；~~`Http3ServerConnection::update_idle_timer` 每请求 2 次 Timer 二叉堆变更~~**[已落地，`eec99541`]**；~~`ClientHttp3Exchange` 纯包装协程与缺少 `try_read`/`try_write` 快路径导致单请求 4–5 层嵌套协程帧~~**[已落地，`de9be09f`]**；~~DATA 帧头每块独立堆分配 + 两次 `stream_.write`~~**[已落地，`746cd40d`]** |
| **P2** | CPU 深度优化 | ~~`ClientHttp3Request` Huffman 长度双次扫描（未复用已有 6 参重载）；`Http3QpackStaticTable` 未预计算合法性标志与 `consteval` 哈希桶；`Http3QpackEncoder` 逐字段 `commit` 间接调用；`Http3Codec` 逐字节 `consume_and_compact(1)`；每请求冗余 2 次 `shared_ptr` 原子 CAS；客户端 `kHttp3ReadChunkSize` 仅 16 KiB~~**[已落地，`b76df3ab`]** |
| **P2** | 内存瘦身 | ~~`Http3ControlStreams::run_peer_uni_stream` 拆小或事件化 + `Http3ControlStreamDecoder` `union` 化 + 双端连接壳层与解码器瘦身~~**[已落地，`a05d00e8` / `debe0a55` / `93cdb340`]**；~~`ServerHttp3Request`（1,224 B → 1,024 B，含 `HttpExchange` 624 B → 512 B）与 `ClientHttp3Request`（712 B → 576 B）去重复配置、死字段、常驻解析器与帧头解析器压缩~~**[已落地，`0a403706`]**；`Http3QpackEncoderIoBufWriter` 默认 `chunk_size` 减去 16 B 控制块对齐 512 B 尺寸类 |

---

## 一、P0 严重缺陷：正确性、协议合规性、死锁与异常安全

### 1.1 `ClientHttp3Request::read_body()` 填满 `max_bytes` 前不返回，破坏流式/SSE/Extended CONNECT 语义 —— **[已修复，commit `886a1229`]**
- **类别**：正确性 / 死锁
- **位置**：`src/http/ClientHttp3Request.cpp:1286-1340`
- **修复与验证**：
  - 在 `ClientHttp3Request::read_body()` 的 `DataPayload` 分支中：消费 `take` 字节后，若 `out.complete()` 为真（`take_prefix` 同步转移了 QUIC FIN），校验 `frame_payload_remaining_ == 0` 并调用 `finish_response()` 后立即返回；否则若 `frame_payload_remaining_ == 0` 则回切 `FrameHeader`，只要 `out.readable_bytes() != 0` 即立即 `co_return out`，不再挂起等待填满 `max_bytes` 或整帧结束（与 `ServerHttp3Request::read_body()` 语义对齐，同时修复了精确命中 `max_bytes` 且携带 FIN 时遗漏 `finish_response()` 的伴生缺陷）。
  - 已在 `tests/Http3ClientConnectionTest.cpp` 新增 3 项回归用例：`ReadBodyReturnsStreamingChunkBeforeMaxBytesOrFin`、`ReadBodyReturnsPartialDataFrameChunkWithoutWaitingForFrameEnd`、`ReadBodyExactMaxBytesFinCompletesResponse`（修复前均确定性复现失败，修复后全部通过）。
- **问题分析**：
  ```cpp
  if (recv_state_ == RecvState::DataPayload) {
      const std::size_t available = inbound_buf_.readable_bytes();
      if (available != 0 && frame_payload_remaining_ != 0) {
          const std::size_t take = std::min<std::uint64_t>(
                  {available, max_bytes - out.readable_bytes(), frame_payload_remaining_});
          ...
          if (out.readable_bytes() == max_bytes) {
              co_return out;
          }
      }
      if (frame_payload_remaining_ == 0) {
          recv_state_ = RecvState::FrameHeader;
          continue;
      }
      ...
      auto read = co_await read_more_input(timeout);
  ```
  当调用方使用默认 `read_body(64 * 1024)` 读取响应体，而服务端发出一个小于 `max_bytes` 的 `DATA` 帧（例如 100 字节的 SSE 事件、分块流式输出、gRPC 帧或 Extended CONNECT 隧道消息）且未关闭流（`FIN = false`）时：
  - `out.readable_bytes()` 为 100（`< max_bytes`），函数**不会返回**，而是继续进入 `FrameHeader` 状态并阻塞在 `co_await read_more_input(timeout)`；
  - 直至攒满 64 KiB 或流收到 FIN，或触发超时（此时 `handle_io_error(TimedOut)` 直接置错并**丢弃已读入 `out` 的 100 字节数据**）。
  - 对比 `ServerHttp3Request::read_body()`（`src/http/ServerHttp3Request.cpp:1306-1308`）：拿到任意非空 body 即立刻 `co_return out`。
- **修复建议**：
  当 `out.readable_bytes() != 0` 且当前已无立即可读的后续 `DATA` 帧字节（即需挂起调用 `read_more_input()` 之前），或每消费完当前缓冲中的 `DATA` 字节后，立即 `co_return out`；仅当 `out` 为空时才挂起等待 `read_more_input()`。

---

### 1.2 `ServerHttp3Request` 全程未校验 `Content-Length` 与实际请求体字节数一致 —— **[已修复，commit `18e2e8a2`]**
- **类别**：协议安全（RFC 9114 §4.1.2）/ 请求走私与截断风险
- **位置**：`src/http/ServerHttp3Request.h:115`、`src/http/ServerHttp3Request.cpp:1174-1378`
- **修复与验证**：
  - 在 `ServerHttp3Request` 新增 `request_body_received_` 计数：在 `begin_body_frame()` 收到 `DATA` 帧头时即刻拦截 `header.length > expected - request_body_received_` 的超长请求体；收到 Trailers `HEADERS` 帧时校验 `request_body_received_ == expected`；在 `read_body()` 的 `FrameHeader`/`DataPayload`/`WaitFin` 所有 FIN 路径累加并精确校验 `request_body_received_ == expected`，不匹配时以 `H3_MESSAGE_ERROR` 关闭流并返回 `IoErr::Invalid`。
  - 已在 `tests/Http3ServerConnectionTest.cpp` 新增 5 项回归用例：`ServerReadBodyRejectsBodyExceedingContentLength`、`ServerReadBodyRejectsMultiFrameBodyExceedingContentLength`、`ServerReadBodyRejectsTruncatedBodyWithFin`、`ServerReadBodyRejectsZeroBodyWhenContentLengthNonZero`、`ServerReadBodyRejectsTruncatedBodyBeforeTrailers`（修复前 5/5 确定性复现失败，修复后全部通过）。
- **问题分析**：
  - `HeaderBlockParser::handle_content_length()` 解析 `content-length` 后仅设置了 `exchange.request_body_spec_ = HttpBodySpec::ContentLength(length)`；
  - 随后的 `ServerHttp3Request::read_body()` **没有任何 `request_body_received_` 计数，也从未将收到的 `DATA` 帧总长度与 `request_body_spec_.content_length()` 比对**；
  - 当客户端声明 `Content-Length: 10`，却实际发送 0 字节 + FIN、5 字节 + FIN 或 1000 字节时，`ServerHttp3Request::read_body()` 全部静默放行并返回 `complete`，违反 RFC 9114 §4.1.2（"A request or response is also malformed if the value of a content-length header field does not equal the sum of the DATA frame lengths that form the body"）。
  - 反观 `ClientHttp3Request`（`src/http/ClientHttp3Request.cpp:1301-1303, 1439-1441`）已正确实现溢出实时拒绝与 FIN 精确比对。
- **修复建议**：
  在 `ServerHttp3Request` 中增加 `std::size_t request_body_received_ = 0;`：
  1. 在 `begin_body_frame()` 收到 `DATA` 帧或 `DataPayload` 消费数据时实时累加并检查是否超过 `content_length()`（防无界超发），超限立即 `fail_read_body(Http3ErrorCode::MessageError)`；
  2. 在流到达 FIN（含 `FrameHeader` 遇 EOF、`DataPayload` 随 `out.complete()` 结束、以及 `TrailerPayload` / `WaitFin` 结束）时校验 `request_body_received_ == content_length()`，不相等则 `fail_read_body(Http3ErrorCode::MessageError)`。

---

### 1.3 `Http3ServerConnection::destroy_connection()` 在建连注册失败路径导致永久泄漏与停机死锁 —— **[已修复，commit `bc300d9d`]**
- **类别**：生命周期 / 死锁 / 内存泄漏
- **位置**：`src/http/Http3ServerConnection.cpp:166-180`、`src/http/endpoint/Http3Endpoint.cpp:125-128`、`src/quic/QuicUdpEndpoint.cpp:2153-2171`
- **修复与验证**：
  - 在 `Http3ServerConnection::destroy_connection()` 中，在 `spawn` 清理协程前统一置 `state_ = Http3ConnectionState::Closing`（若尚未处于 `Closing`/`Closed`），并调用 `local_stream_gate_.cancel_all(common::IoErr::Canceled)` 与 `control_.stop(close_error_)`，确保已排队尚未执行的 `run_start()` 立即早退、以及已挂起在 `local_stream_gate_.attach()` 的启动协程立即唤醒并释放对象（§2.1.1 延迟 `start()` 优化仍保留于第二部分后续落地）。
  - 已在 `tests/Http3ServerConnectionTest.cpp` 新增 2 项回归用例：`DestroyConnectionBeforeAttachCancelsQueuedStart`、`DestroyConnectionWhileStartParkedInGateCancelsCleanly`（修复前均确定性超时挂起，修复后立即完成关闭并释放）。
- **问题分析**：
  触发链路如下：
  1. `QuicUdpEndpoint::create_connection()` 调用 `Http3EndpointWorker::create_connection()`；
  2. `Http3EndpointWorker::create_connection()` 调用 `connections_.link(*connection)`，**并在返回前同步调用 `connection->start()`**（`start_tasks_.add()` + `spawn(run_start)` + 武装 `idle_timer_`）；
  3. 紧接着 `QuicUdpEndpoint.cpp:2163/2167` 注册 CID 哈希表失败（例如 OOM 扩容失败或 CID 碰撞），直接 `return std::unexpected(...)`，局部 `QuicConnection::Lease` 析构且未调用 `quic.close()` / `quic.mark_closed()`；
  4. `QuicConnection` 引用归零触发 `Http3ServerConnection::destroy_connection()`，该函数**未调用 `local_stream_gate_.cancel_all()` 与 `control_.stop()`**，直接 `spawn` 清理协程等待 `join_protocol_tasks()` -> `co_await start_tasks_.join()`；
  5. 下一轮事件循环执行 `run_start()` -> `control_.start()`：由于 `stopping_readers_ == false` 且 `quic_.closing() == false`（处于 `Init` 态），`control_.start()` 挂起在 `co_await local_stream_gate_.attach(...)`；
  6. 因为 `quic_` 从未挂接到 endpoint，永无状态变更回调，`attach()` **永久挂起**，`start_tasks_` 永不归零，`on_closed`（`live_.done()`）与 `delete self` 永不执行，**导致整条 `Http3ServerConnection` 永久泄漏，且 `Http3EndpointWorker::wait_stopped()` 在 `co_await live_.join()` 永久死锁**。
- **修复建议**：
  1. 在 `Http3ServerConnection::destroy_connection()` 中，在 `spawn` 清理任务前无条件置 `state_ = Http3ConnectionState::Closing` 并调用 `local_stream_gate_.cancel_all(common::IoErr::Canceled)` 与 `control_.stop(close_error_)`；
  2. 同时将服务端 `connection->start()` 延迟到 QUIC 进入可开流态（见 §2.1.1），从根源避免未挂接/握手失败连接产生多余协程。

---

### 1.4 连接级 HTTP/3 协议错误仅关闭单流且双端漏拒 HTTP/2 保留帧 `0x02/0x06/0x08/0x09` —— **[已修复，commit `a721c88c`]**
- **类别**：协议合规性（RFC 9114 §7.1 / §7.2.8、RFC 9204 §4.5）
- **位置**：
  - `include/fiber/http/Http3Protocol.h:89-123`
  - `src/http/Http3ControlStreamDecoder.cpp:25`
  - `src/http/ServerHttp3Request.cpp:185-201, 895-902, 972-980`
  - `src/http/ClientHttp3Request.cpp:133-148, 1441-1454`
- **修复与验证**：
  - 在 `include/fiber/http/Http3Protocol.h` 新增公共 `constexpr` 判定 `is_http2_reserved_frame_type()` 与 `is_http3_connection_error()`，由控制流解码器、服务端请求流与客户端请求流共享；
  - 服务端与客户端的 `is_forbidden_request_stream_frame()` 均先拦截 `0x02`/`0x06`/`0x08`/`0x09`；`ServerHttp3Request::run_read_loop()`、`ServerHttp3Request::fail_read_body()` 与 `ClientHttp3Request::fail_response()` 遇到连接级错误（`FrameUnexpected`、`FrameError`、`IdError`、`QpackDecompressionFailed` 等）时同步调用 `conn_->close(error)` 关闭整条 HTTP/3 连接（`MessageError`/`RequestIncomplete`/`ExcessiveLoad` 等流级错误保持仅关闭单流）。
  - 已在 `tests/Http3ServerConnectionTest.cpp` 与 `tests/Http3ClientConnectionTest.cpp` 新增 4 组共 16 项回归子用例：`ServerClosesConnectionOnHttp2ReservedFramesOnRequestStream`、`ServerClosesConnectionOnRequestStreamConnectionErrors`、`ClientClosesConnectionOnHttp2ReservedFramesOnResponseStream`、`ClientClosesConnectionOnResponseStreamConnectionErrors`（修复前全部确定性复现失败，修复后全部通过）。
- **问题分析**：
  1. **漏拒 HTTP/2 保留帧**：`Http3ControlStreamDecoder.cpp:7-9` 正确拒绝了 `0x02` (PRIORITY)、`0x06` (PING)、`0x08` (WINDOW_UPDATE)、`0x09` (CONTINUATION)，但 `ServerHttp3Request` 与 `ClientHttp3Request` 的 `is_forbidden_request_stream_frame()` **均漏掉了这 4 个帧类型**，将其当作未知扩展帧静默跳过，违反 RFC 9114 §7.2.8（MUST 以 `H3_FRAME_UNEXPECTED` 触发**连接错误**）。
  2. **连接级错误降级为流错误**：在请求流上收到 `H3_FRAME_UNEXPECTED`、`H3_FRAME_ERROR`、`H3_ID_ERROR`（客户端收到未授权的 `PUSH_PROMISE`）或 `QPACK_DECOMPRESSION_FAILED` 时，RFC 9114 §7.1 / §7.2.5 / §7.2.8 与 RFC 9204 §4.5 明确要求必须触发**连接错误（`CONNECTION_CLOSE`）**。但 `ServerHttp3Request` 与 `ClientHttp3Request` 均只调用 `stream_.close(error_value(error))`，留下受损连接继续处于 `Running` 状态。
- **修复建议**：
  1. 抽取公共辅助函数 `is_http2_reserved_frame_type(uint64_t)` 与 `is_http3_connection_error(Http3ErrorCode)` 供控制流、服务端请求流、客户端请求流共用；
  2. 命中连接级错误时，在关闭流的同时调用 `conn_->close(error)`（`conn_ != nullptr` 守卫）。

---

### 1.5 `Http3ControlStreams` 在未收到单向流类型前遇到关闭/重置时误撕毁连接 —— **[已修复，commit `db54a760`]**
- **类别**：协议合规性（RFC 9114 §6.2）
- **位置**：`src/http/Http3ControlStreams.cpp:176-187`
- **修复与验证**：
  - 在 `Http3ControlStreams::run_peer_uni_stream()` 读取单向流类型 varint 阶段：遇到 FIN（`*read == 0 && input.complete()`）或终端读错误（`Canceled`/`ConnReset`/`BrokenPipe`）时直接安静退出协程而不触发连接错误，仅对非终端内部错误调用 `fail(Http3ErrorCode::InternalError)`；已识别为关键流（Control / QPACK Encoder / QPACK Decoder）后的关闭或重置仍保持触发 `H3_CLOSED_CRITICAL_STREAM`。
  - 已在 `tests/Http3ControlStreamsTest.cpp` 新增 3 项回归用例：`ToleratesUniStreamClosedBeforeStreamHeader`、`ToleratesUniStreamResetBeforeStreamHeader`、`ToleratesUniStreamClosedMidStreamHeader`（修复前均误报 `H3_STREAM_CREATION_ERROR` 撕毁连接，修复后连接保持健康并正常处理后续控制流）。
- **问题分析**：
  ```cpp
  auto read = co_await reader.lease->read(kHttp3ReadChunkSize, input);
  if (!read) {
      if (read.error() != common::IoErr::Canceled || !stopping_readers_) {
          fail(Http3ErrorCode::StreamCreationError);
      }
      co_return;
  }
  if (*read == 0 && input.complete()) {
      fail(Http3ErrorCode::StreamCreationError);
      co_return;
  }
  ```
  RFC 9114 §6.2 明确规定：
  > "A receiver MUST tolerate unidirectional streams being closed or reset prior to the reception of the unidirectional stream header."
  当对端（例如发起 GREASE 单向流后立即 `RESET_STREAM` 或发 0 字节 FIN 的客户端/服务端）在写入流类型 varint 之前关闭或重置单向流时，当前代码调用 `fail(Http3ErrorCode::StreamCreationError)` **直接关闭整条 HTTP/3 连接**。
- **修复建议**：
  在读取流类型阶段（`stream_type_parser` 未完成前），若收到 0 字节 FIN（`*read == 0 && input.complete()`）或对端 `RESET_STREAM`（`ConnReset`），只要还未消费任何流类型字节（或尚未识别为关键流），应直接安静退出协程而不触发连接错误；若已读入半截 varint 后遇到 FIN，则仍属截断，可按协议关闭或容忍（RFC 9114 §6.2 同样要求容忍流头未收全时的关闭/重置）。

---

### 1.6 `ServerHttp3Request` 请求头校验缺陷：误拒合法 Header Token、漏拒 `proxy-connection` 与 Trailers 连接头 —— **[已修复，commit `6935eece`]**
- **类别**：协议合规性（RFC 9110 §5.6.2、RFC 9114 §4.2 / §4.3.1）
- **位置**：`src/http/ServerHttp3Request.cpp:150-156, 488-502, 573-582, 608-634, 790-888`
- **修复与验证**：
  - 复用 `detail::kHttp2RegularHeaderNameTable` 接受完整 RFC 9110 小写 `tchar` 字段名与 `tchar` 方法名，并拒绝裸 `":"` 伪头名；
  - `regular_header_handler_map()` 补全 `proxy-connection` 禁用拦截，并在 `commit_regular_header()` 对请求头与 Trailers 统一执行 `apply_regular_header_policy()`（Trailers 同步拦截连接级头、`content-length` 与 `te`）；
  - `finalize_pseudo_headers()` 对 `http`/`https` 与经典 `CONNECT` 拒绝包含 `userinfo`（`@`）的 `:authority`。
  - 已在 `tests/Http3ServerConnectionTest.cpp` 新增 4 组共 9 项回归用例：`ServerRequestAcceptsValidTokenHeaderNamesAndMethods`、`ServerRequestRejectsProxyConnectionHeader`、`ServerRequestRejectsAuthorityWithUserinfo`、`ServerReadBodyRejectsForbiddenHeadersInTrailers`（修复前全部确定性失败，修复后全部通过）。
- **问题分析**：
  1. **误拒合法 HTTP Header 名称字符**：`is_valid_header_name_char` 仅允许 `a-z`、`0-9`、`'-'`，拒绝了 RFC 9110 `tchar` 集合中的全部其余 14 个合法字符（`!#$%&'*+.^_`|~`），导致线上常见的带下划线自定义头（如 `x_forwarded_for`、`x_request_id`）全部被误判为 `H3_MESSAGE_ERROR`。同源的 `is_valid_method_char` 也漏掉了数字与合法 `tchar`。而仓库内 `src/http/detail/Http2HeaderDecodeUtil.h:35-57` **早已提供正确的 `consteval` 256 字节查表 `kHttp2RegularHeaderNameTable`**（且 `ClientHttp3Request` 正确实现了完整 `tchar` 校验）。
  2. **漏拒 `proxy-connection`**：`regular_header_handler_map()` 拦截了 `connection`/`keep-alive`/`transfer-encoding`/`upgrade`/`te`，漏掉了 RFC 9114 §4.2 明确列举的连接级头 `proxy-connection`。
  3. **Trailers 跳过连接级头校验**：`commit_regular_header()` 仅在 `target_ == HeaderBlockTarget::Request` 时调用 `apply_regular_header_policy()`，导致请求 Trailers 中携带 `connection` / `transfer-encoding` / `upgrade` 等禁止头时未被拦截。
  4. **`:authority` 未禁止 `userinfo`**：RFC 9114 §4.3.1 规定 `http`/`https` 请求的 `:authority` 不得包含废弃的 `userinfo`（`@`），当前 `handle_authority()` 未做任何校验。
- **修复建议**：
  复用 `detail::is_valid_http2_regular_header_name` / `detail::classify_http2_header_name`，补全 `proxy-connection` 与 Trailers 禁用头校验，并在 `handle_authority` / `finalize_pseudo_headers` 中对 `http`/`https` 禁止 `@`（userinfo）。

---

### 1.7 读写循环 `timeout` 未换算为总截止时间（deadline），慢速对端可无限绕过超时 —— **[已修复，commit `7c8fbf4c`]**
- **类别**：正确性 / 安全（Slowloris 超时绕过）
- **位置**：
  - `src/http/ClientHttp3Request.h:83-86`、`src/http/ClientHttp3Request.cpp:54-75, 845-935, 1185-1410`
  - `src/http/ServerHttp3Request.h:96-97`、`src/http/ServerHttp3Request.cpp:1505-1840`
- **修复与验证**：
  - `ClientHttp3Request::read_header()` 与 `read_body()` 在入口处计算一次 `TimePoint deadline = deadline_after(timeout)`，所有 `read_more_input()` 统一传递 `remaining_timeout(deadline)`，`parse_header_block()` 与 `skip_frame_payload()` 签名改为透传 `TimePoint deadline`；同时 `ClientHttp3Request` 的 `deadline_after()`/`remaining_timeout()` 补齐 `TimePoint::max()` 溢出保护与 `ceil<milliseconds>` 取整（与 `ServerHttp3Request` 对齐）；
  - `ServerHttp3Request::send_header()`、`write_all()`、`write()`（`IoBufChain` 与 `const uint8_t *` 两重载）及 `write_data_frame_header()` 统一在入口计算总 `deadline` 并在循环与帧头+载荷阶段共享 `remaining_timeout(deadline)`。
  - 已在 `tests/Http3ClientConnectionTest.cpp` 与 `tests/Http3ServerConnectionTest.cpp` 新增 4 项回归用例：`ReadHeaderDeadlineCapsSlowTrickledInput`、`ReadBodyDeadlineCapsSlowTrickledInput`、`ServerSendHeaderDeadlineCapsSlowFlowControl`、`ServerWriteAllDeadlineCapsSlowFlowControl`（修复前 200 ms 超时均被拖长至 ~560 ms，修复后均在 ~200 ms 精准超时）。
- **问题分析**：
  - `ClientHttp3Request.cpp:54-71` 虽然定义了 `deadline_after()` 与 `remaining_timeout()` 并在写路径中使用，但 **`read_header()`、`read_body()`、`parse_header_block()`、`skip_frame_payload()` 全部漏用了 deadline**，每轮循环均把原始 `timeout` 原样传给 `read_more_input(timeout)`。
  - `ServerHttp3Request.cpp` 在 `send_header()`（L1473）、`write_all()`（L1554）和 `write_data_frame_header()`（L1612）中同样在 `while` 循环里反复传原始 `timeout`。
  - 恶意或极慢对端只要在每个 `timeout - 1ms` 内收发 1 字节或释放 1 字节流控窗口，就能让单次调用无限延期。
- **修复建议**：
  在上述所有跨多次 `co_await` 的读写入口首行统一计算 `const TimePoint deadline = deadline_after(timeout);`，循环内与子调用统一传递 `deadline` 或 `remaining_timeout(deadline)`。

---

### 1.8 `noexcept` 函数内调用可抛异常 STL API（违反仓库禁用异常规范） —— **[已修复，commit `d26ab9ba`]**
- **类别**：异常安全 / 生命周期（OOM 时直接 `std::terminate()`）
- **位置**：
  - `include/fiber/http/Http3Client.h`、`src/http/Http3Client.cpp`：`Http3Client(...) noexcept` 原先构造 `net::TlsAlpnList alpn_({"h3"})`
  - `include/fiber/http/Http3ClientConnection.h`、`src/http/Http3ClientConnection.cpp`：`Http3ClientConnection(...) noexcept` 原先构造 `const std::string server_name_`、`const std::string verify_name_`
  - `include/fiber/http/endpoint/Http3Endpoint.h`、`src/http/endpoint/Http3Endpoint.cpp`、`src/http/Http3ServerConnection.h/.cpp`：`on_start() noexcept` 原先调用 `std::make_shared<const HttpHandler>(handler)`、`pending_workers_.reserve(count)`、`pending_workers_.push_back(...)`；`create_worker() noexcept` 原先调用 `workers_.push_back(worker)`
- **修复与验证**：
  - `Http3Client` 移除 `net::TlsAlpnList alpn_` 成员，`alpn()` 直接返回静态 `constexpr std::array<std::string_view, 1>{"h3"}`，消除构造期堆分配（同时 `Http3Client` 体积缩减 48 B）；
  - `Http3ClientConnection` 将两个 `std::string` 替换为单块 `new (std::nothrow) char[]` 托管缓冲（`name_storage_` + 长度字段，体积缩减 48 B），OOM 时记录 `init_error_ = IoErr::NoMem` 并由 `connect()` 以 `Http3ClientConnectPhase::ClientInit` / `IoErr::NoMem` 优雅返回；
  - `Http3Endpoint` 直接借用生命周期覆盖全过程的 `const HttpHandler *`（同步为 `Http3ServerConnection` 增加借用 `const HttpHandler &` 重载，消除 `std::make_shared` 与 `std::function` 拷贝分配及请求路径 `shared_ptr` 原子计数），并将 `pending_workers_`/`workers_` 改为 `on_start()` 中 `new (std::nothrow)` 预分配的定长数组，使 `create_worker()` 零分配 O(1) 写入；
  - 已在 `tests/Http3ClientConnectionTest.cpp`、`tests/Http3EndpointTest.cpp`（配合 `tests/support/AllocFailure.h` 的 `ScopedAllocFailure` / `ScopedNothrowAllocFailure`）新增 5 项回归用例：`Http3ClientCtorDoesNotUseThrowingAllocation`、`Http3ClientConnectionCtorDoesNotUseThrowingAllocation`、`Http3ClientConnectionCtorHandlesNameAllocationOom`、`OnStartAndCreateWorkerDoNotUseThrowingAllocation`、`OnStartHandlesNothrowAllocationOomCleanly`（修复前均复现 `std::bad_alloc` 导致 `std::terminate()`，修复后全部通过）。

---

### 1.9 出站头编码潜在空指针解引用与服务端未强制小写 / 未检查对端 `SETTINGS_MAX_FIELD_SECTION_SIZE`
- **类别**：内存安全 / 协议合规性（RFC 9114 §4.2 / §4.2.2）
- **位置**：
  - `include/fiber/http/HttpHeaders.h:39`
  - `src/http/ServerHttp3Request.cpp:1453-1468`
  - `src/http/ClientHttp3Request.cpp:407-410, 440-443, 752-755`
- **问题分析**：
  1. **潜在空指针解引用**：`HttpHeaders::HeaderField::lowcase_view()` 定义为 `return {lowcase_name, name_len};`。三处编码循环均写成：
     ```cpp
     std::string_view name = field.lowcase_view();
     if (name.empty()) {
         name = field.name_view();
     }
     ```
     若某字段通过 `add_view(name, value, nullptr, hash)` 构造（`lowcase_name == nullptr` 且 `name_len > 0`），`name.empty()` 为 `false` 但 `name.data() == nullptr`，随后传入校验/QPACK 编码立即触发空指针解引用。
  2. **服务端可能发出非法大写 Header 名**：`HttpHeaders::add_view("X-Custom", "1")` 直接令 `lowcase_name = name.data()`（并未转小写），而 `ServerHttp3Request::send_header()` 既未校验也未转小写，直接交给 `Http3QpackEncoder::encode_field()` 编码为大写字面量，违反 RFC 9114 §4.2（所有字段名编码前必须小写）。
  3. **服务端未校验对端 `SETTINGS_MAX_FIELD_SECTION_SIZE` 与非法响应头**：`ClientHttp3Request::send_request_header()` 已检查对端 `peer_settings().max_field_section_size` 并拦截非法头，但 `ServerHttp3Request::send_header()` 完全未检查。
- **修复建议**：
  1. 修复 `HttpHeaders::HeaderField::lowcase_view()` 为 `return lowcase_name ? std::string_view{lowcase_name, name_len} : std::string_view{};`（或在调用点先判 `field.lowcase_name != nullptr`）；
  2. 在 `Http3QpackEncoder::append_literal_name_string()` 或 `ServerHttp3Request::send_header()` 中确保字面量名称全小写（热路径先快速扫描是否含 `A-Z`，含大写才通过栈缓冲转小写，零额外分配）；并按需对响应头执行对端 `max_field_section_size` 校验。

---

### 1.10 其他 RFC 9114 / RFC 9204 协议与配置缺陷汇总

| 编号 | 位置 | 缺陷详情与修复建议 |
| --- | --- | --- |
| **1.10a** | `src/http/Http3Codec.cpp:243, 277-311` | **`Http3SettingsParser` 三项 RFC 9114 §7.2.4 偏差**：(1) 未拒绝 HTTP/2 保留设置 ID `0x02`–`0x05`（RFC 9114 §7.2.4.1 要求 MUST 报 `H3_SETTINGS_ERROR`）；(2) 未检测未知/扩展设置 ID 重复出现（RFC 9114 §7.2.4 要求重复 ID 报 `H3_SETTINGS_ERROR`）；(3) 帧体截断或整数跨越 `remaining_` 时一律报 `H3_SETTINGS_ERROR` 而非 RFC 9114 §7.1 要求的 `H3_FRAME_ERROR`。<br>**修复**：拦截 `0x02..0x05`；为解析期增加小型栈去重集合（例如 16–32 项）或在超过上限后拒绝；将截断分支错误码改为 `H3_FRAME_ERROR`。 |
| **1.10b** | `src/http/Http3ServerConnection.cpp:52-56` | **服务端完全忽略客户端 `GOAWAY` 与 `MAX_PUSH_ID` 校验**：`on_control_event` 直接返回 `NoError`，未校验客户端多次 `GOAWAY` 的 Push ID 单调不增（RFC 9114 §7.2.6，递增须报 `H3_ID_ERROR`），也未校验 `MAX_PUSH_ID` 不得递减（RFC 9114 §7.2.7，递减须报 `H3_ID_ERROR`）。 |
| **1.10c** | `src/http/Http3ServerConnection.cpp:44-50`<br>`src/http/Http3Client.cpp:7-12` | **未钳制/拒绝非零 QPACK 动态表配置**：当前 QPACK 仅支持静态表（`capacity == 0`），但若调用方将 `qpack_max_table_capacity` 或 `qpack_blocked_streams` 设为非零，控制流仍会将其通告给对端，导致对端启用动态表后立刻被本端以 `QPACK_DECOMPRESSION_FAILED` / `QPACK_ENCODER_STREAM_ERROR` 断开。<br>**修复**：在构造/配置校验处断言或强制清零为 0，直至动态表实现落地。 |
| **1.10d** | `src/http/ClientHttp3Request.cpp:1194-1201, 1312-1324` | **客户端 `RecvState::WaitFin` 误拒 Trailers 后的未知/GREASE 帧**：RFC 9114 §7.2.8 要求请求流上任意位置（含 Trailers 之后、FIN 之前）均可出现未知扩展/GREASE 帧且必须忽略。服务端 `ServerHttp3Request` 已正确解析并跳过，客户端却见任何字节即报 `H3_FRAME_UNEXPECTED`。 |
| **1.10e** | `src/http/ClientHttp3Request.cpp:914-918, 1226-1230, 1363-1367` | **客户端读响应头超时误发 `H3_GENERAL_PROTOCOL_ERROR (0x101)`**：`parse_header_block()` 内 `read_more_input()` 超时/失败时，`handle_io_error()` 未更新 `response_parse_error_`（仍为初始值 `GeneralProtocolError`），外层 `stream_.close(error_value(response_parse_error_))` 遂向服务端误发协议错误 `0x101`，而非 `H3_REQUEST_CANCELLED (0x10C)`。 |
| **1.10f** | `src/http/ClientHttp3Request.cpp:416, 946-960` | **细节不对称**：客户端 `send_request_header` 检查 `name == "te" && value != "trailers"` 为大小写敏感（RFC 9110 §10.1.4 为大小写不敏感，服务端已用 `equals_ascii_ci`）；1xx 响应未按 RFC 9110 §8.6 禁止 `Content-Length`。 |
| **1.10g** | `include/fiber/http/Http3ServerOptions.h:64`<br>`src/http/endpoint/Http3Endpoint.cpp:180` | **`Http3ServerOptions::enable_early_data` 为死配置项**：`Http3Endpoint::on_start()` 仅透传 `options_.tls.enable_early_data`，从未读取 `options_.http3.enable_early_data`（`tests/interop/InteropServer.cpp:587` 已误以为其生效）。应删除重复字段或在 `on_start` 中与 `options_.tls.enable_early_data` 合并。 |

---

## 二、成员变量生命周期、所有权与资源滞留深度审查

### 2.1 服务端生命周期与所有权链条审视 —— **[已修复，commit `bfd09f37`]**

- **修复与验证**：
  - **2.1.1（延迟启动）**：`Http3ServerConnection` 新增 `start_on_established()`，在 `on_quic_state_change()` 首次到达 `QuicConnectionState::Established` 时再启动控制流与空闲定时器（同时保留 `start()` 显式语义，并在 `graceful_shutdown()`/`run_graceful_shutdown()` 保护 `Prepared` 态在途请求）；`Http3EndpointWorker::create_connection()` 改调 `connection->start_on_established()`。
  - **2.1.2（handler 结束后立即释放内存与回调兜底）**：`HttpExchange` 新增私有 `release_request_memory()` 清空头/尾表、视图及 `BufPool` slab；`QuicStream` 新增 `has_send_aborted_callback()`/`reset_send_aborted_callback()`；`ServerHttp3Request::run_read_loop()` 所有退出路径均调用 `release_after_read_loop()` 立即释放 `inbound_buf_`、`handler_owner_` 与 `exchange_.pool_` 并断言/兜底清理中断回调。
  - **2.1.3（`Draining` 态轻量化拒绝）**：`Http3ServerConnection::create_peer_stream()` 在 `self.closing()` 为真时直接返回轻量裸流 `Http3ControlStreams::create_stream()`，避免构造 1,240 B `ServerHttp3Request`、分配 4 KiB `BufPool` 与虚假递增 `request_count_`。
  - **2.1.4（分片启动失败上报）**：`Http3Endpoint::Options` 新增 `on_shard_start_error` 回调，`Http3Endpoint` 新增原子状态 `failed_shard_count()` / `shard_start_error()`（`on_start()` 重置）；`Http3EndpointWorker::start()` 增加 `!admitting_` 早退并在 `endpoint_.start()` 失败时上报错误。
  - 已在 `tests/Http3ServerConnectionTest.cpp` 与 `tests/Http3EndpointTest.cpp` 新增 4 项回归用例：`StartOnEstablishedDefersControlStreamAndIdleTimerUntilHandshakeCompletes`、`ServerRequestReleasesBufferedInputAndPoolMemoryAfterHandlerReturns`、`DrainingRejectsNewRequestWithoutConstructingServerRequestOrBumpingRequestCount`、`ShardStartFailureReportsErrorAndCallbackAndResetsOnRestart`（全部通过，`run_tidy.sh -j 4` 0 finding）。

```
Http3Endpoint (options_, tls_param_, handler_)
  └── Http3EndpointWorker (per-loop, owns QuicUdpEndpoint + Http3ConnectionRegistry + live_ WaitGroup)
        └── Http3ServerConnection (堆对象, 由 QuicConnection::Lease 引用计数驱动释放)
              ├── QuicConnection quic_             [endpoint 持 1 Lease; 每个 ServerHttp3Request 持 1 Lease]
              ├── QuicLocalStreamGate              [引用 quic_]
              ├── Http3ControlStreams control_     [引用 quic_/gate; peer_readers_ 协程不持 QuicConnection::Lease]
              └── ServerHttp3Request (堆对象, 由 QuicStream::Lease 驱动释放)
                    ├── quic_lease_                [声明在 stream_ 之前 → 最后释放，保证 ~ServerHttp3Request() 访问 conn_ 安全]
                    ├── stream_                    [QuicConnection::streams_ 与 run_read_loop 共享 Lease]
                    └── exchange_                  [内嵌 BufPool、HttpHeaders 等]
```

> **正面设计确认**：`ServerHttp3Request` 中成员声明顺序为 `conn_` → `quic_lease_` → `stream_` → `inbound_buf_` → `exchange_`，析构时先执行 `~ServerHttp3Request()` 函数体调用 `conn_->end_server_request()`，再逆序销毁 `exchange_` → `inbound_buf_` → `stream_`，最后才释放 `quic_lease_`，确保 `Http3ServerConnection` 必定存活至 `stream_` 与记账彻底结束。

发现的 4 处服务端生命周期与资源滞留缺陷：

1. **握手完成前过早调用 `connection->start()`**（`src/http/endpoint/Http3Endpoint.cpp:127`、`src/http/Http3ServerConnection.cpp:95-110`）
   - 收到首个客户端 Initial 建连时即刻调用 `connection->start()`：立刻 spawn `run_start()`、构造 `control_.start()` 协程、编码 `SETTINGS` `IoBuf`、堆分配本地控制流 `QuicStream`、挂入 `local_stream_gate_` 等待，并向 `EventLoop` 插入 `idle_timer_`。
   - **危害**：不仅与 §1.3 死锁耦合，而且在每次握手失败/超时/半开连接攻击时白白制造 2 个协程帧 + 1 个 `QuicStream` + 1 个 `IoBuf` + 1 次 Timer 堆操作；正常连接也在整个握手 RTT 期间多挂 2 个空等协程。
   - **建议**：在 `on_quic_state_change()` / `on_quic_capacity_change()` 首次发现 `quic.can_open_local_stream(Unidirectional)`（收到客户端传输参数且 1-RTT 可写）时再启动控制流与空闲定时器。

2. **`ServerHttp3Request` 在业务 handler 结束后的响应尾包交付期滞留大块内存 + 未清理中断回调**（`src/http/ServerHttp3Request.cpp:928-941`）
   - 为防止 `Draining` 连接过早关闭丢弃仍在 QUIC 发送队列中的响应尾包，`ServerHttp3Request` 有意延迟到 `QuicStream` 退役时才析构（可能持续数个 RTT 乃至数秒）。
   - 但 `run_read_loop()` 在 `co_await (*handler_)(exchange_)` 返回后：
     - **未调用 `inbound_buf_.clear()`**：若 handler 提前返回（如 401/403/404/限流）未读完请求体，最多 **128 KiB** 的未消费 `IoBufChain` 将一直滞留到响应被对端完全 ACK；
     - **未释放 `handler_owner_` 与 `exchange_` 池内存**（`exchange_.pool_` 中全部请求头、URI 与业务临时分配）；
     - **未防御性清理 `stream_.clear_send_aborted_callback()`**：若某个自定义调用方未通过 `ResponseChannelClosedAwaiter` 而是直接注册了回调且遗漏清理，handler 栈帧销毁后若对端发 `STOP_SENDING` 将触发栈 UAF。
   - **建议**：在 `run_read_loop()` 调用 `exchange_.set_io(nullptr)` 之后，立即执行 `inbound_buf_.clear();`、`handler_owner_.reset();`，并断言/清理 `stream_` 上不再挂载任何 `send_aborted_callback_`；条件允许时提供 `exchange_.release_request_memory()` 释放 `BufPool` 大块 slab。

3. **`Draining` 态拒绝新请求仍构造完整 `ServerHttp3Request` 并污染 `request_count_`**（`src/http/Http3ServerConnection.cpp:61-77`）
   - 当连接已处于 `Draining`/`Closing` 时，对端在途的新双向请求流触发 `create_peer_stream()`，仍会 `new ServerHttp3Request`（1,240 B，持 `quic_lease_`、拷贝 TLS 信息、自增 `conn.next_request_number()`），紧接着 `on_peer_stream_attached()` 发现 `self.closing()` 又立刻 `stream.close(RequestRejected)` 将其废弃。
   - **建议**：在 `create_peer_stream()` 中判断 `if (self.closing()) return Http3ControlStreams::create_stream();`，直接用 320 B 轻量裸流承载 `RequestRejected`，避免 1,240 B 构造开销与 `request_count_` 虚假递增。

4. **`Http3EndpointWorker::start()` 失败静默吞错**（`src/http/endpoint/Http3Endpoint.cpp:82-85`）
   - `endpoint_.start()` 失败时仅静默 `endpoint_.close()`，调用方 `Http3Endpoint::on_serve()` 与 `Server` 无从感知某分片启动失败。建议记录错误日志或通过状态反馈给 `Http3Endpoint`。

---

### 2.2 客户端生命周期与所有权缺陷 —— **[已修复，commit `33c45959`]**

- **修复与验证**：
  - **2.2.1（对端 QUIC 关闭感知与 `wait_closed()` 顺序）**：`Http3ClientConnection` 抽取 `enter_closing_state()`，`on_quic_state_change()` 检测到 `quic.closing()` 时同步推进 `Closing`、取消 `local_stream_gate_`、调用 `detach_client_requests()` 并停止 `control_`；`abort_connect()` 先记录 `close_code` 再关闭 QUIC 避免回调覆盖；`wait_closed()` 改为先 `co_await quic_.wait_closed()` 再 `co_await join_protocol_tasks()`，消除连接存活期间提前置 `Closed`。
  - **2.2.2（`ClientHttp3Exchange` 析构/移动赋值自动中止与解绑）**：`ClientHttp3Request` 新增 `detach_exchange()`，`~ClientHttp3Exchange()` 与 `operator=(ClientHttp3Exchange &&)` 自动中止未完成流（响应已完但上传未完时以 `H3_NO_ERROR` reset）、注销 `request_entry_` 并清零 `pool_`/头指针，消除悬垂指针与 `graceful_shutdown` 3s 阻塞。
  - **2.2.3（响应缓冲及时释放）**：`ClientHttp3Request::parse_header_block()` 退出即调用 `qpack_decoder_.release()`；新增 `release_response_buffers()` 在 `finish_response()`、`fail_response()`、`handle_io_error()`、`abort()`、`reject_from_goaway()`、`handle_connection_close()` 与 `detach_exchange()` 统一清理 `inbound_buf_` 与 QPACK scratch。
  - **2.2.4（控制流与基类卫生）**：`Http3ControlStreams::stop()` 及 `start()`/`send_goaway()` 写失败路径均重置 `local_control_stream_`，且在挂起 `write()` 期间持有局部 `QuicStream::Lease` 防并发 `stop()` 悬空；移除 `ClientHttp3Exchange` 与手写移动操作矛盾的 `common::NonMovable` 基类。
  - 已在 `tests/Http3ClientConnectionTest.cpp`、`tests/Http3ClientTest.cpp`、`tests/Http3ControlStreamsTest.cpp` 新增 6 项回归用例（全量 `ctest` 3388/3388 通过，`run_tidy.sh -j 4` 0 finding，ASan 客户端/控制流全套通过，`build-qlog` 编译通过）。

1. **`Http3ClientConnection::on_quic_state_change()` 未感知对端 QUIC 关闭/超时**（`src/http/Http3ClientConnection.cpp:128-130`）
   - 当前仅调用 `local_stream_gate_.on_state_change()`。若服务端在建立连接后未打开单向控制流（或单向流尚未到达）即发送 QUIC `CONNECTION_CLOSE` 或触发 QUIC idle timeout：
     - `Http3ClientConnection::state_` 停留在 `Running`；
     - 已注册的 `client_requests_` 不会收到 `on_connection_close` 回调；
     - 调用方若未显式 `shutdown()` 而直接 `co_await wait_closed()`，`join_protocol_tasks()` 会在 `quic_.wait_closed()` 之前提前把 `state_` 设为 `Closed` 且未停止控制流。
   - **建议**：在 `on_quic_state_change()` 中检测 `if (quic.closing() && state_ != Closing && state_ != Closed)`，同步推进连接进入 `Closing`、调用 `detach_client_requests()` 与 `control_.stop()`。

2. **丢弃未完成 `ClientHttp3Exchange` 留悬垂 `BufPool *pool_` 并拖慢 `graceful_shutdown` 至 3 秒**（`include/fiber/http/ClientHttp3Exchange.h:26-27`、`src/http/ClientHttp3Request.h:109`）
   - `ClientHttp3Exchange` 注释声明“析构不自动 cancel”，但调用方极易将 `mem::BufPool pool;` 作为局部栈变量传入 `open_exchange(pool)`。一旦未完成请求直接离开作用域（如 `when_any` 取消或早退）：
     - `ClientHttp3Exchange` 析构仅释放其自身的 `QuicStream::Lease`，而 `QuicConnection::streams_` 仍持有另一份 `Lease`，导致 `ClientHttp3Request` 继续存活并持有已销毁的 **`pool_` 悬垂指针**；
     - `request_entry_` 仍挂在 `conn_->client_requests_`，导致后续 `conn.graceful_shutdown()` 在 `client_request_group_.join()` **白等满 `drain_timeout_`（默认 3s）**，且服务端可继续灌入数据占满接收流控窗口。
   - **建议**：在 `~ClientHttp3Exchange()` 中若 `stream_` 仍有效且 `!finished`（非 `Complete` 且非 `Error`），自动调用 `abort(IoErr::Canceled)`（或至少在 `ClientHttp3Request` 中增加 `detach_exchange()` 立即注销 `request_entry_`、`pool_ = nullptr` 并 `stop_read`/`reset`）。

3. **`ClientHttp3Request` 响应结束/中止后长期滞留 `qpack_decoder_.scratch_` 与 `inbound_buf_`**（`src/http/ClientHttp3Request.cpp:1426-1491`）
   - `qpack_decoder_` 的堆缓冲 `scratch_` 与 `inbound_buf_` 直到 `~ClientHttp3Request()` 才释放。在 `finish_response()`、`fail_response()`、`abort()` 以及头部块解码完毕后应立即清空 `inbound_buf_` 并释放 `qpack_decoder_` 缓冲（更彻底的方案是像 `ServerHttp3Request` 一样将 `qpack_decoder_` 移出 `ClientHttp3Request` 成员，见 §4.2）。

4. **其余生命周期卫生问题**：
   - `Http3ControlStreams::local_control_stream_` 在 `start()` 写失败或 `stop()` 后未置空，导致连接关闭期间继续持有 320 B `QuicStream` 句柄（`src/http/Http3ControlStreams.cpp:85-98, 348-358`）；
   - `ClientHttp3Exchange` 同时继承 `public common::NonMovable` 又手写移动构造/移动赋值（`include/fiber/http/ClientHttp3Exchange.h:20-24`），语义矛盾，应移除 `NonMovable` 基类。

---

### 2.3 服务端单向流内存放大风险（`initial_max_streams_uni = 128`） —— **[已修复，commit `1a0a0c24`]**
- **位置**：`src/http/endpoint/Http3Endpoint.cpp:58`、`include/fiber/quic/QuicConnection.h:68`、`src/http/Http3ControlStreams.cpp:129-135`
- **修复与验证**：
  - **收紧 HTTP/3 对端单向流上限**：在 `include/fiber/http/Http3Protocol.h` 定义公共常量 `kHttp3MinPeerUnidirectionalStreams = 3`（RFC 9114 §6.2）、`kHttp3DefaultMaxPeerUnidirectionalStreams = 16` 及 `normalize_http3_peer_unidirectional_stream_limit()`；`Http3ServerOptions::transport.initial_max_streams_uni` 默认值收紧为 `16`，并在 `Http3EndpointWorker::init()`、`Http3ServerConnection::make_quic_options()` 与 `Http3ClientConnection::make_quic_options()` 统一归一化钳制到 `[3, 16]`。
  - **拆分对端单向流协程帧**：将 `Http3ControlStreams::run_peer_uni_stream()` 的 `Control` / `QpackEncoder` / `QpackDecoder` 分支拆分为独立 `[[gnu::noinline]]` 子协程，Release (`-O3`) 实测 `run_peer_uni_stream` 帧大小从 `512 B` 降至 `224 B`（`run_control_stream` `408 B`、`run_qpack_encoder_stream` `144 B`、`run_qpack_decoder_stream` `160 B`），单连接空单向流最坏常驻内存放大从 `110.0 KiB` 降至 `9.25 KiB`（-91.6%）。
  - **QUIC 中途失败 `opened_count` 泄漏保护**：`QuicConnection::create_peer_stream()` / `get_or_create_peer_stream()` 改为先校验并逐流在 `attach_stream()` 成功后推进 `window.opened_count`，避免跳跃流 ID 循环中途 OOM 或回调关闭连接时把未创建的流 ID 永久计入 `opened_count`。
  - 已在 `tests/Http3ServerConnectionTest.cpp`、`tests/Http3EndpointTest.cpp`、`tests/QuicConnectionTest.cpp` 新增 3 项回归用例（全量 `ctest` 3391/3391 通过，`run_tidy.sh -j 4` 0 finding，`build-qlog` 编译通过）。
- **问题分析**：
  - `Http3ClientConnection` 已显式将对端单向流上限收紧为 `kHttp3PeerUnidirectionalStreamLimit = 16`（`src/http/Http3ClientConnection.cpp:18, 74`）；
  - 但 `Http3EndpointWorker::init()` 直接沿用 QUIC 默认值 `initial_max_streams_uni = 128`；
  - HTTP/3 协议仅需 3 条关键对端单向流（Control + QPACK Encoder + QPACK Decoder）及少量 GREASE 流。单个恶意客户端可在 1 个 ~1 KB UDP 包内连续开启 128 条 0 字节单向流（不发送流类型也不发 FIN），瞬间在服务端强制分配：
    `128 × (320 B QuicStream + 512 B run_peer_uni_stream + 48 B SpawnTask) = 112,640 B`（**>110 KiB / 连接**）常驻内存。
- **修复建议**：
  1. 在 `Http3EndpointWorker::init()` 中默认将 `initial_max_streams_uni` 限制为合理 HTTP/3 上限（例如默认 `16`，或允许用户显式调小但不高于合理上限）；
  2. 结合 §4.1 取消或大幅缩小每条未分类/QPACK 单向流的常驻协程帧。

---

## 三、CPU 热路径性能优化

### 3.1 `Http3QpackDecoder::parse_string_data` 缺失零拷贝快路径 + 线性扩容重分配 —— **[已落地，commit `7d9c9ac8`]**
- **类别**：CPU / 内存分配热路径
- **位置**：`src/http/Http3QpackDecoder.cpp:249-263, 338-353`
- **修复与验证**：
  - **零拷贝快路径**：`Http3QpackDecoder::parse_string_data()` 在 `string_received_ == 0 && available >= string_length_` 时直接将连续输入切片指针传给回调并推进 `pos`，跳过 `scratch_` 堆分配与 `std::memcpy`。
  - **跨 chunk 指数扩容与布局瘦身**：`ensure_scratch_capacity()` 改为 2 的幂次指数扩容（下限 256 B，上限钳制至 `max_string_size_`）；移除死状态 `PrefixRequiredInsertCountCont` 与冗余成员 `integer_prefix_max_`，`sizeof(Http3QpackDecoder)` 由 `72 B` 降至 `56 B`。
  - 已在 `tests/Http3QpackDecoderTest.cpp` 补充零拷贝/零分配解码、指数扩容、上限钳制、OOM、错后安全及结构体大小等回归单测。
- **问题分析**：
  ```cpp
  if (!ensure_scratch_capacity(string_length_)) {
      return common::IoErr::NoMem;
  }
  std::memcpy(scratch_.get() + string_received_, pos, take);
  pos += take;
  string_received_ += static_cast<std::uint32_t>(take);
  return handle_string_complete();
  ```
  - 99% 以上的 HTTP/3 `HEADERS` 帧完整落在单个 QUIC 包的单个 `IoBuf` 内，字面量 Header 名称与值完全连续地位于 `[pos, end)`；
  - 但当前实现**对每一个字面量 name 和 value 都无条件调用 `ensure_scratch_capacity()` + `std::memcpy()`**，拷贝到堆上 `scratch_` 后立刻把 `(scratch_.get(), string_length_)` 传给回调（回调紧接着又拷贝或 Huffman 解码到 `BufPool`）；
  - 更糟的是，`ensure_scratch_capacity(size)` 按精确 `size` 申请 `new uint8_t[size]` 而非指数扩容——**单次请求解码多个长度递增的字面量头（如 6 B → 14 B → 24 B → 64 B → 180 B → 400 B）会连续触发 5–8 次 `new[]` + `delete[]`！**
- **优化建议**：
  1. **零拷贝快路径**：当 `string_received_ == 0 && available >= string_length_` 时，直接将 `pos` 作为只读指针传给 `on_name_*` / `on_value_*`，`pos += string_length_`，**完全跳过 `scratch_` 分配与 `memcpy`**（99% 请求 QPACK 解码器零堆分配）；
  2. **跨 chunk 慢路径**：`ensure_scratch_capacity` 按 2 的幂次（下限如 256 B，上限 `max_string_size_`）扩容，消除递增重分配；同时删除死状态 `State::PrefixRequiredInsertCountCont` 与冗余成员 `integer_prefix_max_`。

---

### 3.2 `Http3ServerConnection::update_idle_timer()` 每请求 2 次 Timer 二叉堆抖动 —— **[已落地，commit `eec99541`]**
- **类别**：CPU 热路径（Timer 堆操作）
- **位置**：`src/http/Http3ServerConnection.cpp:78-82, 111-116, 176-192`
- **修复与验证**：
  - **惰性截止时间更新**：在 `Http3ServerConnection` 新增 `std::chrono::steady_clock::time_point idle_deadline_{}`（`idle_timer_armed()` 改为判断 `idle_deadline_ != time_point{}`）。请求活跃期仅清零 `idle_deadline_` 而不从 `EventLoop` 二叉堆摘除 `idle_timer_`；活跃请求归零时仅以 O(1) 刷新 `idle_deadline_`（带 `time_point::max()` 溢出保护），仅在 `!idle_timer_.is_in_heap()` 时入堆，稳态请求路径 Timer 堆操作降为 0。
  - **到期重插与长请求不空转**：`on_idle_timeout()` 在连接已关闭/有活跃请求/`idle_deadline_` 未设置时直接清零返回不重插；若 `loop.now() < idle_deadline_` 则按延长后的 `idle_deadline_` 重插一次堆；否则触发 `graceful_shutdown()`。`cancel_idle_timer()` 与 `~Http3ServerConnection()` 同步维护与校验 `idle_deadline_` 不变量。
  - 已在 `tests/Http3ServerConnectionTest.cpp` 新增 3 项回归用例（`LazyIdleTimerKeepsHeapEntryAcrossActiveRequestAndExtendsDeadline`、`LazyIdleTimerDropsParkedEntryDuringLongRequestAndRearmsOnCompletion`、`LazyIdleTimerCancelledWhenClosingDuringActiveRequest`），常规/ASan 88/88 通过，`build-qlog` 编译通过。
- **问题分析**：
  - 每次新请求到达（`on_peer_stream_attached`，`live_server_requests_` 0 → 1）调用 `update_idle_timer()` 执行 `loop.cancel(idle_timer_)`（二叉堆删除）；
  - 每次请求析构（`end_server_request`，`live_server_requests_` 1 → 0）调用 `update_idle_timer()` 执行 `loop.post_at(now + 70s)`（二叉堆插入）。
  - 在高频串行请求或单流压测场景下，**每个 HTTP/3 请求都在 EventLoop 定时器堆上执行 1 次删除 + 1 次插入**。
- **优化建议**：
  复用 QUIC 侧已落地的惰性截止时间模式（参考 `feature/quic_optimization_review_2026-12.md` §3.2）：
  - 增加 `std::chrono::steady_clock::time_point idle_deadline_{};`；
  - 请求开始时**不取消**已在堆中的 `idle_timer_`；请求归零时仅以 O(1) 刷新 `idle_deadline_ = loop.now() + options_.idle_connection_timeout`（仅当 `!idle_timer_.is_in_heap()` 时插堆）；
  - 仅当 `on_idle_timeout()` 70 秒后真正触发时，检查 `live_server_requests_ == 0 && now >= idle_deadline_`，未到期则按剩余时间重插一次堆。**热路径 Timer 堆操作降为 0**。

---

### 3.3 多层嵌套协程帧分配与缺少 `try_read`/`try_write` 同步快路径 —— **[已落地，commit `de9be09f`]**
- **类别**：CPU / 堆分配热路径
- **位置**：
  - `include/fiber/http/ClientHttp3Exchange.h`、`src/http/ClientHttp3Exchange.cpp`
  - `src/http/Http3FrameWriter.h`、`src/http/Http3FrameWriter.cpp`
  - `src/http/ServerHttp3Request.h`、`src/http/ServerHttp3Request.cpp`
  - `src/http/ClientHttp3Request.h`、`src/http/ClientHttp3Request.cpp`
- **修复与验证**：
  - **`ClientHttp3Exchange` 零包装转发与 `send_request_header` 压平**：7 个读/写方法（含下沉到 `ClientHttp3Request` 的 `write_all(buf, len)`）均改为非协程直接转发（仅空指针冷路径走 `make_error_task`），常规路径 0 包装帧；`send_request_header()` 移除 `ensure_request_opened()` 并先走 `local_stream_gate().try_attach()` 快路径与内联 `try_write_chain_all()` + `WritableAwaiter`，配合栈上 `prepare_request_header()` 与 RAII `WriteOperationGuard`，将 5 层嵌套压平为单层 296 B 协程帧且严格保持懒求值语义。
  - **消除双端中间 I/O 子协程与 `write()` 栈编码 DATA 帧头**：移除双端 `read_more_input()`、`write_data_frame_header()` 及客户端 `write_frame()` 协程，统一改用 `try_read_more_input()`、`try_write_chain_all()`、`try_write_bytes_all()` + 直接 `ReadableAwaiter`/`WritableAwaiter`；新增 `http3_encode_data_frame_header()` 让双端 `write()` 直接在栈缓冲编码 2–9 B DATA 帧头并走 `stream_.try_write(hdr, len, false)`（零 `IoBuf`/`IoBufChain` 分配）；双端 `write_all(buf, len)` 与 `*_data_frame_active_` 续写分支均改为单层协程；双端 `send_header`/`write_trailer` 将 152 B `Http3QpackEncoderIoBufWriter` 抽入同步栈辅助函数。
  - **未知/GREASE 帧同步短路与头解析快慢路径分离**：全部 5 处 `skip_frame_payload` 先走 `try_skip_buffered_payload()`（0 字节及单包已缓冲未知帧 0 协程分配）；双端 `parse_header_block` 与服务端 `parse_request_header` 拆分为栈上同步快路径 + `[[gnu::noinline]]` 冷路径协程，避免 `HeaderBlockParser` 内联膨胀调用方帧（同时保留半截损坏头 + 提前 FIN 的精确错误码优先级）。
  - **Release (`-O3 -DNDEBUG`) 协程帧实测对比**：`ServerHttp3Request::run_read_loop` 从 **720 B → 80 B**（-88.9%）；`ServerHttp3Request::read_body` 从 **672 B → 392 B**（-41.7%）；`ServerHttp3Request::send_header` 从 **312 B → 288 B**；`ClientHttp3Request::read_body` 从 **424 B → 368 B**；`ClientHttp3Exchange` 7 个读/写入口热路径从 **192 B → 0 B**；`ClientHttp3Exchange::send_request_header` 5 层嵌套 → **单层 296 B**。
  - 已在 `tests/Http3ServerConnectionTest.cpp` 与 `tests/Http3ClientConnectionTest.cpp` 新增 8 项回归用例（常规 HTTP/3 全套 280/280 通过，ASan 139/139 通过，`build-qlog` 编译通过，`./run_tidy.sh -j 4` 0 finding）。
- **问题分析**：
  1. **`ClientHttp3Exchange` 6 个接口均为 192 B 纯转发协程**：
     `write_all` / `write` / `write_trailer` / `read_header` / `read_body` 仅仅检查 `req == nullptr` 后 `co_return co_await req->...`，导致单次客户端 `write()` 叠出 **5 层堆上协程帧**（`Exchange::write` 192 B → `Request::write` → `write_data_frame_header` → `write_frame` → `QuicStream::write`）；单次 `read_body()` 叠出 **4 层堆上协程帧**（192 B + 424 B + `read_more_input` + `QuicStream::read`）。
  2. **缺乏 `stream_.try_read()` / `stream_.try_write()` 同步快路径**：
     在请求头已随首个 QUIC 包抵达、或发送窗口充足的 95%+ 常规路径下，仍要无条件构造 `read_more_input()` + `QuicStream::read()` 或 `write_frame()` + `QuicStream::write()` 协程帧。
  3. **0 字节未知/GREASE 帧仍分配 `skip_frame_payload` 协程**：
     `ServerHttp3Request.cpp:1140, 1261, 1361` 与 `ClientHttp3Request.cpp:1255, 1383` 在 `header.length == 0` 时未短路，仍调用 `co_await skip_frame_payload(0, ...)` 触发一次堆协程分配。
- **优化建议**：
  1. `ClientHttp3Exchange` 中不需要挂起前置步骤的方法（`write_all(IoBufChain)`、`write`、`write_trailer`、`read_header`、`read_body`）改为**普通同步函数直接返回 `req->...(...)`**（仅 `req == nullptr` 时调用一个小辅助协程返回 `Invalid`），立省 192 B/次堆帧分配；
  2. 在 `ServerHttp3Request` 与 `ClientHttp3Request` 的发包与读包处先走 `stream_.try_write()` / `stream_.try_read()`，仅在返回 `WouldBlock` 时才进入 `co_await stream_.write()` / `co_await stream_.read()`；内联消除 `read_more_input()` 与 `write_frame()` 中间协程；
  3. 仅当 `header.length != 0` 时才调用 `skip_frame_payload()`；将 `ServerHttp3Request::parse_header_block()` 拆出同步快路径（当 `inbound_buf_.readable_bytes() >= header.length` 时同步栈上解码，零协程分配），同时避免将 `HeaderBlockParser` 内联膨胀到 `run_read_loop()`（720 B）和 `read_body()`（672 B）协程帧中。

---

### 3.4 DATA 帧头每块独立堆分配 `IoBuf` + 双段 `IoBufNode` + 两次 `stream_.write()` —— **[已落地，commit `746cd40d`]**
- **类别**：CPU / 内存分配热路径
- **位置**：
  - `include/fiber/common/mem/IoBuf.h`、`src/common/mem/IoBuf.cpp`
  - `include/fiber/common/mem/IoBufChain.h`、`src/common/mem/IoBufChain.cpp`
  - `src/http/Http3FrameWriter.h`、`src/http/Http3FrameWriter.cpp`
  - `src/http/ServerHttp3Request.h`、`src/http/ServerHttp3Request.cpp`
  - `src/http/ClientHttp3Request.h`、`src/http/ClientHttp3Request.cpp`
- **修复与验证**：
  - **`IoBuf` / `IoBufChain` 独占前置空间原地前插**：为 `IoBuf` 新增 `storage_headroom()` 与 `prepend_headroom(size_t)`（仅 `unique()` 时允许回退 `pos_` 并在需要时向 `storage_begin` 收窄 `view_begin_`，同时将 `use_count()` 加载内存序加固为 `acquire`），使 `retain_slice()` 产生的 H2/H3 切片在独占后同样可原地复用物理前置空间；为 `IoBufChain` 新增 `try_prepend_headroom(size_t)` 自动清理前导空节点并维护 `readable_bytes_`。
  - **统一 `Http3FrameWriter` 原地前插、单块构造与小帧同步合并**：`http3_prepare_data_frame()` 优先走 `try_prepend_headroom()` 原地写帧头（0 堆分配、0 新 `IoBufNode`），共享或空间不足时回退 `prepend`；新增 `http3_data_frame_header_len()`、`http3_build_data_frame()`（支持 `copy_len <= declared_payload_len` 单次精确分配）及 `[[gnu::noinline]]` 同步非协程辅助 `http3_try_write_small_data_frame()`（`<= 512 B` 栈上拼装 `[hdr | body]` 单次 `stream_.try_write()`，可直接合并进 `HEADERS` 尾部 `IoBuf` 且绝不膨胀调用方协程帧）。
  - **双端 `write_all` / `write` 消除双次分配与 1008 B 独立帧头浪费**：双端 `write_all(buf, len)` 在 `*_data_frame_active_` 续写分支改为直接 `try_write_bytes_all(..., end)`，在 `!active` 分支小包走 `http3_try_write_small_data_frame()`、大包走单次分配 `http3_build_data_frame()`；双端 `write(IoBufChain &)` 在 `write_available() > hdr_len` 且命中 headroom 时单次 `stream_.try_write(chunk)`（失败自动 `chunk.consume(hdr_len)` 无损回滚）；双端 `write(buf, len)` 小包走 `http3_try_write_small_data_frame()`、中大包按 `min(len, available - hdr_len)` 单块构造单次 `try_write(std::move(*frame), fin)`；窗口 `<= hdr_len` 时保持既有路径确保 `STREAM_DATA_BLOCKED` 上报语义不变。
  - **测试与验证**：在 `tests/IoBufTest.cpp`、`tests/IoBufChainTest.cpp`、`tests/Http3CodecTest.cpp`、`tests/Http3ServerConnectionTest.cpp`、`tests/Http3ClientConnectionTest.cpp` 新增 13 项单测与回归用例（含 `ScopedNothrowAllocFailure` 零分配与 `NoMem` 回滚校验）；全量 `ctest` 3434/3434 通过、ASan 169/169 通过、`build-qlog` 编译通过、`./run_tidy.sh -j 4` 0 finding；Release (`-O3 -DNDEBUG`) 协程帧实测双端 `write_all`/`write` 维持在 272–352 B（512 B 小帧栈缓冲未逸出）。
- **问题分析**：
  1. **`write_all(const uint8_t *buf, size_t len, ...)` 双次分配**：服务端（`ServerHttp3Request.cpp:1572-1595`）与客户端（`ClientHttp3Exchange.cpp:74-103`）先分配 `IoBuf::allocate(len)` 并 `memcpy`，再调用 `http3_prepare_data_frame(chunk)` 分配**第二个** 2–9 字节的 `IoBuf` 并 `prepend` 第二个 `IoBufNode`！
  2. **`write(buf, len)` / `write(chain)` 拆成两次独立 `stream_.write()`**：先 `co_await write_data_frame_header()` 分配 2–9 B `IoBuf` + 构造 `IoBufChain` + `co_await stream_.write(chain)`，再 `co_await stream_.write(buf, len)`。这不仅多出 2 层协程与 1 次堆分配，还会把 2–9 B 帧头作为独立小 extent 塞入 `QuicStreamSendQueue`（而 `QuicStreamSendQueue::try_append_bytes` 原本具备小块合并能力，传 `IoBufChain` 反而绕过了合并！）。
  3. **`http3_prepare_data_frame(IoBufChain &chunk)` 未利用头部 `headroom()`**：在反向代理（如 `lite_nginx`）转发上游 HTTP/1/H2/H3 响应体时，上游读出的 `IoBuf` 经消费响应头/帧头后通常自带 >=9 字节 `headroom()`，若 `chunk.front()->unique() && headroom >= frame_header_len`，可直接前写帧头实现**零堆分配、零 `IoBufNode` 增长**。
- **优化建议**：
  1. `write_all(const uint8_t *buf, size_t len, bool end)` 直接单次分配 `IoBuf::allocate(hdr_len + len)`，前写帧头、后 `memcpy` 载荷，单节点入队；
  2. `write_data_frame_header` 改用 16 B 栈数组编码后调用 `stream_.try_write(hdr_buf, hdr_len, false)`（走 `QuicStreamSendQueue::try_append_bytes` 与后续载荷自动合并进同一 `IoBuf`），仅 `WouldBlock` 时回退异步 `stream_.write()`；
  3. 为 `mem::IoBuf` 增加 `prepend_headroom(size_t)`（或在 `IoBuf::allocate` 为响应体预留 9 B headroom），让 `http3_prepare_data_frame()` 优先原地写入帧头，零分配。

---

### 3.5 QPACK 编解码、帧头解析与头部查表热路径优化 —— **[已落地，commit `b76df3ab`]**
- **修复与验证**：
  - **Huffman 消除重复扫描 & 失败清理保护**：`ClientHttp3Request::on_name_huffman` / `on_value_huffman` 改为单次计算 `hpack_huffman_decoded_length()` 并透传至 `detail::materialize_*_huffman(..., decoded_len, ...)`（由 3 遍降至 2 遍；`ServerHttp3Request` 同步复用该实现并删除死函数 `copy_to_pool`）；同时修复回归测试暴露出的 `ClientHttp3Request::parse_header_block_sync/slow` 在回调 `fail_response()` 清空 `inbound_buf_` 后仍误调 `consume_and_compact()` 的缺陷。
  - **QPACK 静态表 `consteval` 索引与预计算标志**：`Http3QpackTableEntryView` 新增 `flags`（伪头/合法常规名/合法值/禁用连接头/`te`/`content-length`）；`Http3QpackStaticTable` 的 99 项静态表（24 B/项）与 `uint8_t` 分链哈希索引（1,420 B → 355 B，逆序插入保持桶链升序）改为 `constexpr`/`consteval` 落入 `.rodata`；`Http3QpackDecoder::Ops::on_indexed_name` 改为传 `TableEntryView`；双端命中静态常规项跳过逐字符校验与策略查表，并保留 index 4（`content-length: 0`）在请求/响应与 Trailers 中的完整校验语义。
  - **QPACK 编码器批量 `commit`**：`Http3QpackEncoder` 新增 `output_pending_` 与 `flush_output()`，仅在 `ensure_output()` 切块 `acquire` 前与 `finish()` 时批量回调 `output_ops_.commit()`，并合并 2 B 前缀写入与单字节整数/连续写快路径。
  - **`Http3Codec` 批量读取**：`Http3FrameHeaderParser` 在单 `IoBuf` 内合并解码 `Type + Length` 并单次 `consume_and_compact(n1 + n2)`；`Http3VarintParser`、`Http3FrameVarintParser`、`Http3SettingsParser`、`Http3QpackPrefixIntParser` 全部改为按 `IoBuf` 节点批量消费。
  - **去每请求 `shared_ptr` 拷贝与其余热点**：`Http3ServerConnection::create_peer_stream()` 统一传 `*self.handler_`，移除 `ServerHttp3Request::handler_owner_`（省 16 B/请求与 `shared_ptr` 建连路径每请求 2 次原子 CAS）；`ClientHttp3Request::prepare_request_header()` 合并为单遍校验+编码；`:protocol`/`host` 哈希提为 `constexpr`；客户端 `kHttp3ReadChunkSize` 提升至 `128 KiB` 且 `read_body()` 按 `clamp(max_bytes, 16 KiB, 128 KiB)` 读取。
  - **测试与验证**：在 `tests/Http3QpackDecoderTest.cpp`、`tests/Http3QpackEncoderTest.cpp`、`tests/Http3CodecTest.cpp`、`tests/Http3ServerConnectionTest.cpp`、`tests/Http3ClientConnectionTest.cpp` 新增 6 组回归用例；全量 `ctest` 3440/3440 通过、ASan HTTP/3 288/288 通过、`build-qlog` 编译通过、`./run_tidy.sh -j 4` 30 TU 0 finding。

1. **`ClientHttp3Request` Huffman 解码做 3 遍全扫描**（`src/http/ClientHttp3Request.cpp:1022-1081`）
   - `on_name_huffman` / `on_value_huffman` 先调用 `hpack_huffman_decoded_length()` 校验 `max_field`，紧接着调用 `detail::materialize_name_huffman(pool, data, len, name, hash)`（5 参重载），而该重载内部**又调用了一次 `hpack_huffman_decoded_length()`**，随后才调用 `hpack_huffman_decode_exact()`！
   - `src/http/detail/Http2HeaderDecodeUtil.h:20-29` **已提供接收预计算 `decoded_len` 的 6 参 / 5 参重载**，直接传入即可立省 1 遍全字节 Huffman 扫描。

2. **`Http3QpackStaticTable` 未预计算合法性标志且 `bucket_index()` 运行时初始化**（`include/fiber/http/Http3QpackStaticTable.h`、`src/http/Http3QpackStaticTable.cpp:124-137`）
   - 对比 `Http2HpackTableEntryView` 已内置 `flags`（`kFlagValidRegularName` / `kFlagValidRegularField`），QPACK 静态表全部 99 项均为常量合法字段，但每次命中静态表索引（如 `:status 200`、`content-type: application/json`、`accept: */*`）后，`ServerHttp3Request` 和 `ClientHttp3Request` 仍逐字符重跑 `validate_field()` 并查 `regular_header_handler_map()` / `is_forbidden_connection_header()`；
   - `bucket_index()` 可直接改为 `inline constexpr` / `consteval` 静态常量存入 `.rodata`，消除每次 `find()` 的函数局部静态守卫检查。

3. **`Http3QpackEncoder` 逐字节/逐字段回调 `output_ops_.commit()`**（`src/http/Http3QpackEncoder.cpp:324-336, 444-460`）
   - 仅写 2 字节 QPACK 前缀就调两次 `append_byte(0x00)` → 两次 `commit(1)`；编码一个含 10 个头的 `HEADERS` 帧会触发 **~25–30 次函数指针间接调用 + `IoBufChain::commit_back()`**。
   - **优化**：在 `Http3QpackEncoder` 中记录 `output_committed_` / 块起始指针，仅在切换下一个 `IoBuf` 块（`ensure_output` 触发 `acquire` 前）与 `finish()` 时批量 `commit` 一次，每帧仅 1–2 次调用。

4. **`Http3Codec` 逐字节调用 `in.consume_and_compact(1)`**（`src/http/Http3Codec.cpp:13-21, 25-52, 344-386`）
   - `Http3VarintParser`、`Http3FrameVarintParser`、`Http3SettingsParser`、`Http3QpackPrefixIntParser` 每读 1 字节都调一次 `in.consume_and_compact(1)`。
   - **优化**：在 `Http3VarintParser::parse()` 中增加单 `IoBuf` 快路径：直接检查 `buf->readable() >= needed`，一次性解码 1/2/4/8 字节后仅调一次 `in.consume_and_compact(needed)`（对 `Http3FrameHeaderParser` 甚至可在同一 `IoBuf` 内一次读完 Type + Length 两个 varint，单次 `consume_and_compact`）。

5. **每请求多余的 `std::shared_ptr<const HttpHandler>` 原子引用计数操作**（`src/http/ServerHttp3Request.h:107`、`src/http/Http3ServerConnection.cpp:64`）
   - `ServerHttp3Request` 已持有 `quic_lease_`（保证宿主 `Http3ServerConnection` 及其成员 `handler_` 存活至 `ServerHttp3Request` 析构之后），但 `create_peer_stream()` 仍把 `std::shared_ptr<const HttpHandler>` 按值拷贝进每个请求，导致**每条 HTTP/3 请求多出 1 次原子 `fetch_add` + 1 次原子 `fetch_sub`**（多核压测下共享同一 `HttpHandler` 控制块会产生跨核 cache-line 弹跳！）。
   - **优化**：服务端内部创建改走已有重载 `ServerHttp3Request::create(id, self, self.options_, *self.handler_)`（仅存裸指针 `const HttpHandler *`，零原子 CAS），并移除 `ServerHttp3Request` 中冗余的 `handler_owner_`（16 B）。

6. **其他热点细节**：
   - `ClientHttp3Request::send_request_header()` 对 `head.headers` 遍历两遍（校验一遍 + 编码一遍），可合并为单遍（遇错 `writer.abort()`）；`http_header_name_hash(":protocol")` 与 `ServerHttp3Request.cpp:614` 的 `http_header_name_hash("host")` 可提为 `constexpr` 常量；
   - `ClientHttp3Request` 的 `kHttp3ReadChunkSize` 仅 `16 KiB`（`src/http/ClientHttp3Request.cpp:28`），而 `ServerHttp3Request` 为 `128 KiB`（`src/http/ServerHttp3Request.cpp:31`），导致客户端读取大响应体（默认 `read_body(64 KiB)`）需循环调用 4 次 `stream_.read(16 KiB)`，建议与服务端对齐为 `64 KiB`–`128 KiB` 或按 `std::min(max_bytes, 128 KiB)` 动态读取。

---

## 四、内存占用与结构体布局瘦身

### 4.1 单连接常驻内存瘦身（每连接可省 ~1.4–1.8 KiB） —— **[已落地，commit `a05d00e8` / `debe0a55` / `93cdb340`]**
- **修复与验证**：
  - **事件化与控制流内联（`a05d00e8`、`debe0a55`）**：对端单向流改由 `QuicStream::set_read_callback` 驱动，彻底消除最多 `3×512 B` 常驻 `run_peer_uni_stream` 协程帧；`Http3ControlStreams` 内联 `local_control_stream_` 与首条 `PeerUniStream`，将 3 个单向流解码器提升为每连接唯一实例并将 `Http3ControlStreamDecoder` 子解析器 `union` 化。
  - **Codec 与控制流解码器瘦身（`93cdb340`）**：移除 `Http3VarintParser` / `Http3FrameHeaderParser` / `Http3PayloadSkipParser` 死 `error_` 成员与死状态；`Http3FrameVarintParser` / `Http3QpackPrefixIntParser` 及两个 QPACK 控制流解码器改为仅存 2 B `io_error_`；`Http3SettingsParser` 用细化 `State` 错误态替代 16 B `error_` 并消除 7 B padding（88 B → 64 B）；`Http3ControlStreamDecoder` 拆包错误码与状态字节（128 B → 96 B）。实测 `Http3VarintParser`/`Http3PayloadSkipParser`/`Http3QpackPrefixIntParser` 32 B → 16 B、`Http3FrameHeaderParser` 72 B → 40 B、`Http3FrameVarintParser` 40 B → 24 B、`Http3Qpack{Encoder,Decoder}StreamDecoder` 56 B → 24 B、`PeerUniStream` 464 B → 448 B。
  - **`Http3ControlStreams` 与双端连接壳层瘦身（`93cdb340`）**：
    - `Http3ControlStreams` 去 `QuicLocalStreamGate &` 依赖（`start()` 优先直调 `try_attach_local_stream`，仅 `Busy` 慢路径进入 `[[gnu::noinline]]` 单等待者 `StartWaiter`，由 `on_local_stream_change()` 唤醒、`stop()` 取消），`ops_` 改为 `const Ops &`（-16 B），`local_settings_` 压缩为有效字段（-24 B，`local_settings()` 按值返回），总计 1,192 B → **1,040 B**（-152 B）；
    - `Http3ServerConnection` 移除 56 B `local_stream_gate_`、16 B `handler_owner_`（`handler_` 改为非空引用）、8 B 冗余 `live_server_requests_`（复用 `server_request_group_.count()`）并重排尾部字段消除 7 B padding，实测 7,504 B → **7,264 B**（-240 B，含对端 2 条 QPACK 流堆内存合计 -272 B）；
    - `Http3ClientConnection` 由 `Http3Client` 构造期钳制 `local_settings` QPACK 字段为 0 以保留 `const Http3Settings &local_settings()`，移除 4 个重复配置副本（-32 B），保持 `identity_error_` 位于 `quic_` 之前并重排小字段消除 24 B padding，无缓存存储回调时在 `connect()` 成功后释放 `name_storage_` 堆缓冲，实测 7,456 B → **7,248 B**（-208 B）。
  - **测试与验证**：在 `Http3CodecTest`、`Http3ControlStreamDecoderTest`、`Http3QpackControlStreamDecoderTest`、`Http3ControlStreamsTest`、`Http3ServerConnectionTest`、`Http3ClientConnectionTest` 补充全套 `static_assert(sizeof(...))` 布局锁定与 `StartWaitsForPeerUnidirectionalCreditAndCancelsOnStop` 回归用例；全量 `ctest` 3442/3442 通过、`build-asan` HTTP/3 290/290 通过、`build-qlog` 编译通过、`./run_tidy.sh -j 4` 23 TU 0 finding。

当前单条空闲服务端 HTTP/3 连接实际常驻内存由以下部分组成：
- `Http3ServerConnection` 本体：**6,440 B**（其中 `QuicConnection` 5,976 B + H3 层 464 B）
- 1 条本地控制流 + 最多 3 条对端控制/QPACK 流：`4 × 320 B` = **1,280 B**
- 最多 3 个常驻 `run_peer_uni_stream` 协程帧：`3 × 512 B` = **1,536 B**
- **合计约 9,256 B / 连接**（16,384 连接/分片 ≈ **144.6 MiB/分片**，4 分片 ≈ **578 MiB**）。

具体瘦身项：

1. **拆分/瘦身 `Http3ControlStreams::run_peer_uni_stream`（最高节省 1,024–1,536 B / 连接）**
   - 当前所有对端单向流（Control、QPACK Encoder、QPACK Decoder、未知流）共享同一 512 B 巨型协程帧（因为 272 B `Http3ControlStreamDecoder` 与 `Http3ControlStreamEvent` 48 B 都在栈内）；
   - **第一步（低改动）**：将 `Http3ControlStreamDecoder` 内 4 个互斥子解析器放入 `union` 并去除死 `error_` 字段（**272 B → ≤112 B**），并将 `run_peer_uni_stream` 的三个 `switch` 分支拆为独立子协程（QPACK Encoder / Decoder 仅需 40 B 解码器，帧大小可从 512 B 压至 ~160–192 B），单连接立省 **~900–1,000 B**；
   - **第二步（高收益）**：为 `QuicStream` 增加轻量的只读数据到达回调（或在 `Http3ControlStreams` 侧用无协程状态机驱动控制/QPACK 单向流），**彻底消除 3×512 B = 1,536 B 常驻协程帧**（4 分片 64K 连接可直省 **~96 MiB**）。

2. **`Http3ServerConnection` H3 壳层瘦身（464 B → ~336 B，省 ~128 B / 连接）**
   - `QuicLocalStreamGate local_stream_gate_`（56 B）：服务端全生命周期只建 1 条本地控制流，无需常驻完整双队列 `QuicLocalStreamGate`（待控制流挂接后即不再使用），可按需延迟或简化为轻量状态；
   - `Http3ControlStreams::ops_` 由按值拷贝（24 B）改为 `const Ops &`（8 B，省 16 B）；`local_settings_`（32 B）在服务端可由 `options_` 计算或仅保留实际有效字段；
   - 删除与 `server_request_group_.count_` 完全重复的 `live_server_requests_`（8 B，为 `LocalWaitGroup` 补 `count()` 访问器即可）；
   - 重排 `state_`（1 B）与 `cleanup_started_`（1 B）紧邻，消除 **14 B padding**（省 8 B）；
   - 在 `Http3EndpointWorker` 场景下 `Http3ServerConnection` 复用 worker 持有的 `HttpHandler`，避免每连接 16 B `shared_ptr` 副本（可保留指针 8 B）。

3. **`Http3ClientConnection` H3 壳层瘦身（520 B → ~408 B，省 ~112 B / 连接）**
   - 删除与 `client_.options()` 重复的 4 个成员：`drain_timeout_`、`max_header_field_size_`、`max_header_list_size_`、`max_qpack_string_size_`（**共省 32 B**，直接通过 `client_.options()` 访问）；
   - 重排 `allow_insecure_` / `identity_error_` / `state_` / `peer_goaway_received_` 紧邻，消除 **27 B padding**（省 24 B）；
   - 将仅握手期使用的 `handshake_timeout_` / `allow_insecure_` / `keylog_` / `keylog_ctx_` / `identity_error_`（及缓存键字符串）做紧凑管理，去掉 2×`std::string`（64 B + 堆分配），同时一并解决 §1.8 `noexcept` 抛异常问题。

### 4.2 单请求内存瘦身 —— **[已落地，commit `0a403706`]**
- **修复与验证**：
  - **`Http3FrameHeaderParser` 压缩（40 B → 24 B）**：抽取内部共享 `parse_varint_into()`，直接向 `header_.type`/`header_.length` 解码，移除内嵌 `Http3VarintParser` 与尾部 padding。
  - **`HttpExchange` 跨协议瘦身（624 B → 512 B，-112 B；同步令 `ServerHttp2Request` 984 B → 872 B）**：删除全仓库未写入的死成员 `trailer_bufs_`（-48 B）；将仅 H1 使用的 `header_bufs_`（-48 B）外置至 `Http1Connection::run()` 局部循环体（声明在 `HttpExchange` 之前保证析构顺序安全）并透传给 `parse_request()`；将 `method_`/`version_` 移至 `pool_` 之前消除 8 B 空基类碰撞 padding，将 `request_trailers_complete_` 移入尾部标志区消除 7 B padding。
  - **`ServerHttp3Request` 瘦身（1,224 B → 1,024 B，-200 B，精准落入 1 KiB 尺寸类）**：`conn_` 改为构造期非空引用，移除 `handler_`（-8 B）、5 个重复配置副本（-32 B + 1 B）、`current_frame_`（-16 B，改为 `parse_frame_header_once()` 出参）、重复 `response_content_length_`（-8 B）与死成员 `handler_done_`（1 B），将 `body_recv_state_` 移入 `bool` 区消除 7 B padding，叠合 `Http3FrameHeaderParser` (-16 B) 与 `HttpExchange` (-112 B)。
  - **`ClientHttp3Request` 瘦身（712 B → 576 B，-136 B）**：将常驻 `Http3QpackDecoder`（56 B）与头解码期状态（`current_head_`、`pending_name_`、`pending_name_hash_`、`current_field_section_size_` 及 6 个单字节标志）重构为局部 `HeaderBlockParser`（同步快路径落栈、慢路径在 `[[gnu::noinline]] parse_header_block_slow()` 协程帧内随作用域 RAII 自动释放 `scratch_`，并清理死函数 `copy_to_pool()`）；移除 `current_frame_`（-16 B）并将 `request_method_` 移至尾部消除 4 B padding，叠合 `Http3FrameHeaderParser` (-16 B)。
  - **测试与验证**：在 `Http3CodecTest`、`Http3ServerConnectionTest`、`Http3ClientConnectionTest` 锁定 `static_assert(sizeof(...))` 布局边界并补充跨 `IoBuf` 帧头切分及跨包头帧超时清理回归用例；常规全量 `ctest` 3443/3443 通过、`build-asan` HTTP/1/2/3/Exchange 724/724 通过、`build-qlog` 编译通过、`./run_tidy.sh -j 4` 覆盖全部 94 个受影响 TU 0 finding。

1. **`ServerHttp3Request`（1,240 B → ~1,128 B，省 ~112 B / 请求；配合 `HttpExchange` 可至 ~1,024 B）**
   - 移除 `handler_owner_`（16 B）与 `handler_`（8 B，直接经 `conn_` 访问）→ **-24 B**（且去 2 次原子 CAS）；
   - 移除 5 个从 `Http3ServerOptions` 复制的字段（`max_header_field_size_`、`max_header_list_size_`、`max_qpack_string_size_`、`header_timeout_`、`extended_connect_enabled_`，32 B + 4 B pad），改为仅持 `const Http3ServerOptions &`（或经 `conn_` 读取）→ **-32 B**；
   - 压缩 `Http3FrameHeaderParser`（72 B → 32 B，移除未使用的两个 16 B `error_` 字段）→ **-40 B**；
   - 移除与 `response_body_spec_.content_length()` 重复的 `response_content_length_`（8 B）、死成员 `handler_done_`（1 B），并将 `body_recv_state_` 移至 `bool` 区消除 7 B padding → **-16 B**；
   - **跨协议联动说明**：`HttpExchange`（624 B）内嵌的 `header_bufs_`（48 B）+ `trailer_bufs_`（48 B）仅 HTTP/1 使用，HTTP/2 与 HTTP/3 全程闲置（96 B），且 `HttpExchange` 与首成员 `BufPool` 共享 `NonCopyable`/`NonMovable` 空基类导致偏移 0→8 产生 **8 B 空基类碰撞 padding**（调整首成员顺序即可立省 8 B，按需外置 H1 缓冲可再省 96 B）。

2. **`ClientHttp3Request`（736 B → ~584 B，省 ~152 B / 请求）**
   - 将常驻的 `Http3QpackDecoder qpack_decoder_`（72 B）以及 64 B 仅头解码期字段（`current_head_`、`pending_name_`、`pending_name_hash_`、`current_field_section_size_` 及 5 个布尔标志）重构为局部 `HeaderBlockParser`（与 `ServerHttp3Request` 对齐），只在 `parse_header_block()` 期间存在于栈/帧上，解码完毕即自动销毁释放 `scratch_`；
   - 同步受益于 `Http3FrameHeaderParser` 压缩（-40 B）与 `request_method_` 4 B padding 消除。

### 4.3 分配器尺寸类对齐优化
- **位置**：`src/http/Http3QpackEncoderIoBufWriter.h:19`、`src/http/ServerHttp3Request.cpp:1443`、`src/http/ClientHttp3Request.cpp:418, 745`
- **问题分析**：
  `mem::IoBuf::allocate(cap)` 会在 `cap` 之前附加 `kIoBufControlBlockSize = 16 B`（`include/fiber/common/mem/IoBuf.h:15`）。当前三处构造 `Http3QpackEncoderIoBufWriter` 均传入 `chunk_size = 512`，实际向底层分配器请求 **528 B**，跨越 512 B 尺寸类向上取整到 **640 B 或 1,024 B**，每帧浪费 112–496 B。
- **优化建议**：
  将默认 `chunk_size` 定义为 `constexpr std::size_t kDefaultQpackEncoderChunkSize = 512 - mem::kIoBufControlBlockSize;`（496 B），精准落入 512 B 尺寸类。

---

## 五、分阶段落地路线图与验证建议

| 阶段 | 包含条目 | 预期收益 | 验证方式 |
| --- | --- | --- | --- |
| **Phase 1：P0 缺陷修复** | §1.1–§1.10 全部条目 | 消除流式读死锁、建连失败永久泄漏/停机死锁、`Content-Length` 校验漏洞、RFC 9114/9204 协议合规漏洞、超时绕过与 `noexcept` 终止风险 | 补充定向单元测试（流式小帧 `read_body`、`Content-Length` 失配、CID 注册失败释放、HTTP/2 保留帧连接级关闭、0 字节单向流重置、`tchar` 头名、慢速超时）；ASan 构建全量 `ctest` + H3 互操作测试 |
| **Phase 2：生命周期与安全加固** | §2.1–§2.3 全部条目 | 消除 handler 尾包期内存滞留、客户端 `ClientHttp3Exchange` 悬垂 `pool_` 与 3s 退场拖慢、以及服务端单向流 110 KiB/包内存放大 | 新增 ASan teardown 回归测试（早退丢弃未完成 `ClientHttp3Exchange`、服务端未读完 body 提前回包、多单向流上限测试） |
| **Phase 3：CPU 热路径优化** | §3.1–§3.5 全部条目 | QPACK 解码 99% 零分配零拷贝；单请求省 2 次 Timer 堆操作、省 2–4 层协程帧分配、省 2 次原子 CAS、省 DATA 帧头独立分配与重复 Huffman 扫描 | 使用 `example/http3_benchmark_client` + `lite_nginx` 对比优化前后小包 RPS、1 MiB 吞吐、P99 延迟与 `perf` 火焰图（重点观察 `malloc/free`、Timer 堆与 QPACK 占比） |
| **Phase 4：内存与布局瘦身** | §4.1–§4.3 全部条目 | 空闲连接常驻内存压降 **1.4–1.8 KiB/连接**（64K 连接省 ~90–115 MiB）；单请求本体压降 **112–152 B**；消除 528 B 尺寸类跨级浪费 | `static_assert(sizeof(...))` 锁定目标布局；万级空闲 H3 连接 RSS 实测对比 |
