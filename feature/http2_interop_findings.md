# HTTP/2 双向交叉验证问题记录与修复清单

本文集中记录 HTTP/2 双向交叉验证各阶段发现的真实协议合规与互通问题，便于后续统一修复与回归验证。

> 配套设计方案见 `feature/http2_interop_matrix_design.md`。

---

## 1. Phase 1 基线摘要（2026-12-02）

- 报告产物：`temp/http2-interop-phase1-report.json`
- 复现命令：
  ```bash
  scripts/interop/prepare_http2_interop_tools.sh
  cmake --build build --target http2_probe http2_hpack_probe
  scripts/interop/http2_matrix.sh --json temp/http2-interop-phase1-report.json
  ```
- 指标汇总：
  - `H-DEC-ALL`（`http2jp/hpack-test-case` → `Http2HpackDecoder`）：**446 / 446 stories**（47,142 blocks）= **100%**
  - `H-ENC-ALL`（`Http2HpackEncoder` → Go `x/net/http2/hpack`）：**32 / 32 stories**（3,384 blocks）= **100%**
  - `S-D7-01`（`h2spec` TLS ALPN `h2`）：**124 / 141**（`total=146`，4 项 `PRIORITY` 预期豁免，1 项跳过，**17 项非豁免失败**，`active_after_drain=0`）
  - `S-D7-02`（`h2spec` 明文 `h2c`）：**123 / 141**（`total=146`，4 项 `PRIORITY` 预期豁免，1 项跳过，**18 项非豁免失败**，`active_after_drain=0`）

---

## 2. 问题列表（已全部修复并通过全量回归验证）

### [H2-BUG-01] ~~HPACK 解码错误返回了流级 `RST_STREAM`，而非连接级 `GOAWAY(COMPRESSION_ERROR)`~~ — **FIXED**
- **严重度**：High（RFC 9113 §4.3 / RFC 7541：HPACK 动态表为连接级状态，解码失败必须终止整条连接）
- **命中用例（9 项）**：
  - `http2/4.3/1`：Sends invalid header block fragment
  - `hpack/2.3.3/1`：Indexed header field representation with invalid index
  - `hpack/2.3.3/2`：Literal header field representation with invalid index
  - `hpack/4.2/1`：Dynamic table size update at the end of header block
  - `hpack/5.2/1`：Huffman padding longer than 7 bits
  - `hpack/5.2/2`：Huffman padded by zero
  - `hpack/5.2/3`：Huffman containing EOS symbol
  - `hpack/6.1/1`：Indexed header field with index 0
  - `hpack/6.3/1`：Dynamic table size update larger than `SETTINGS_HEADER_TABLE_SIZE`
- **当前行为**：发送 `RST_STREAM(PROTOCOL_ERROR)` 且保持连接存活。
- **期望行为**：发送 `GOAWAY(COMPRESSION_ERROR)` 并关闭连接。
- **定位**：`src/http/Http2Connection.cpp` 中 `handle_headers_payload` / `handle_continuation_payload` 在 `stream->on_headers_payload_recv(...)` 返回错误时，未区分“HPACK 解码错误（连接级 `COMPRESSION_ERROR`）”与“HTTP 语义头校验错误（流级 `PROTOCOL_ERROR`）”，统一落到了 `handle_stream_error(fhr.stream_id, Http2ErrorCode::ProtocolError, err)`。

### [H2-BUG-02] ~~流状态机违例发送了 `RST_STREAM`，而非连接级 `GOAWAY`~~ — **FIXED**
- **严重度**：High（RFC 9113 §5.1 / §5.1.1）
- **命中用例（2 项）**：
  - `http2/5.1/12`：`closed` 状态的流收到 `HEADERS` 帧 → 期望连接错误 `GOAWAY(STREAM_CLOSED)`，当前发送了 `RST_STREAM`
  - `http2/5.1.1/2`：新流 ID 数值小于先前已打开流 ID → 期望连接错误 `GOAWAY(PROTOCOL_ERROR)`，当前发送了 `RST_STREAM`
- **定位**：`src/http/Http2Connection.cpp` 中 `handle_headers_payload` 对 `!stream && !is_idle_stream(fhr.stream_id)` 的分支调用了 `handle_stream_error(..., StreamClosed)` 而非 `raise_connection_error(Http2ErrorCode::StreamClosed)`；且对流 ID 倒退未按 `PROTOCOL_ERROR` 连接级报错区分处理。

### [H2-BUG-03] ~~部分连接级错误直接关闭 TCP，未先发送对应 `GOAWAY` 错误码~~ — **FIXED**
- **严重度**：Medium（RFC 9113 §4.2 / §6.9.1；在 h2c 下未发 GOAWAY 且内核接收缓冲尚有未读字节时易触发 TCP RST）
- **命中用例（2 项）**：
  - `http2/6.9.1/2`：多次 `WINDOW_UPDATE` 使连接流控窗口超过 `2^31 - 1` → 期望 `GOAWAY(FLOW_CONTROL_ERROR)`，当前直接关闭连接
  - `http2/4.2/2`：发送超过 `SETTINGS_MAX_FRAME_SIZE` 的 `DATA` 帧 → 期望 `GOAWAY(FRAME_SIZE_ERROR)`，当前在 `read_frames` 直接返回 `IoErr::Invalid` 关连，明文 `h2c` 下客户端偶发/必现 `connection reset by peer`
- **定位**：
  - `src/http/Http2Connection.cpp`：`handle_window_update_payload` 在连接级 `next_window > kMaxFlowControlWindow` 分支直接返回 `IoErr::Invalid`，应改为 `raise_connection_error(Http2ErrorCode::FlowControlError)`；
  - `src/http/Http2Connection.cpp`：帧头解析 `current_header.length > options_.max_frame_size` 直接返回 `IoErr::Invalid`，应改为 `raise_connection_error(Http2ErrorCode::FrameSizeError)`（并刷新写出 `GOAWAY` 再优雅关闭）。

### [H2-BUG-04] ~~HTTP/2 请求头规范性校验缺失（大写头名 / connection-specific 头 / 非法 `TE`）~~ — **FIXED**
- **严重度**：High（RFC 9113 §8.2 / §8.2.2，同时涉及代理降级走私安全面）
- **命中用例（3 项）**：
  - `http2/8.1.2/1`：header field name 包含大写字母 → 当前返回 `200 OK`
  - `http2/8.1.2.2/1`：包含 connection-specific 头（如 `connection: keep-alive`、`proxy-connection`、`keep-alive`、`transfer-encoding`、`upgrade`）→ 当前返回 `200 OK`
  - `http2/8.1.2.2/2`：`te` 头值不是 `"trailers"`（如 `te: trailers, deflate`）→ 当前返回 `200 OK`
- **期望行为**：拒绝该请求（流错误 `RST_STREAM(PROTOCOL_ERROR)` 或连接错误 `GOAWAY(PROTOCOL_ERROR)`）。
- **定位**：`src/http/ServerHttp2Request.cpp`（及 `src/http/detail/Http2HeaderDecodeUtil.cpp`）的入站常规头字段校验逻辑（Client 侧入站响应头校验也建议一并核查）。

### [H2-BUG-05] ~~`content-length` 与实际 `DATA` 载荷总长不匹配未拒绝~~ — **FIXED**
- **严重度**：High（RFC 9113 §8.1.1 / RFC 9110 §8.6，涉及请求走私风险）
- **命中用例（2 项）**：
  - `http2/8.1.2.6/1`：单 `DATA` 帧长度与 `content-length` 不一致 → 当前返回 `200 OK`
  - `http2/8.1.2.6/2`：多 `DATA` 帧总长度与 `content-length` 不一致 → 当前返回 `200 OK`
- **期望行为**：当累计收到字节超过声明的 `content-length`，或收到 `END_STREAM` 时累计字节小于声明的 `content-length`，应触发流错误 `RST_STREAM(PROTOCOL_ERROR)`。
- **定位**：`src/http/ServerHttp2Request.cpp` / `src/http/detail/Http2BodyRecvState.cpp`（注意需区分 `HEAD` / 无 body 场景及 `CONNECT` 隧道；Client 侧响应 `content-length` 校验也建议一并核查）。

---

## 3. Phase 2 基线摘要（Nginx 1.31.3 / `curl` / `h2load` 双向互通）

- 报告产物：`temp/http2-interop-phase2-report.json`
- 复现命令：
  ```bash
  cmake --build build --target http2_probe http2_hpack_probe
  scripts/interop/http2_matrix.sh --filter '^(S-D[126]|C-|H-)' --json temp/http2-interop-phase2-report.json
  ```
- 指标汇总：**19 / 19 PASS，Gate = PASS，未发现新的协议或互通缺陷**：
  - **轴 A（`curl` nghttp2/1.71.0 + `h2load` nghttp2/1.59.0 → 本项目 Server）**：`9 / 9 PASS`（TLS 1.3/1.2 ALPN `h2`、HTTP/1.1 降级与 `allow_http1=0` 拒绝、明文 `h2c` prior-knowledge、GET/HEAD、2 MiB 跨窗口流式 GET SHA-256、1 MiB 全双工 POST `/echo` SHA-256、`h2load` 单连接 32 并发流 × 128 请求零失败）。
  - **轴 B（本项目 `Http2ClientConnection` / `Http2ConnectionPoolCore` → Nginx 1.31.3）**：`8 / 8 PASS`（TLS 1.3/1.2 ALPN `h2`、明文 `h2c`、HEAD + 2 MiB GET SHA-256、8 KiB 小流控窗口 + Nginx `limit_rate 512k`、单连接 32 并发混合尺寸流零串包、Nginx `keepalive_requests 4` 触发真实 `GOAWAY` 时连接池 12/12 无损切换 3 条新连接、连接池 `idle_timeout` 自动回收且 `join()` 后残留连接数为 0）。
  - **轴 C（HPACK 离线双向）**：`2 / 2 PASS`（446/446 decode stories，32/32 encode stories）。
  - **M4 / M5 卫生指标**：`stream_integrity_mismatch_count = 0`、`flow_control_stall_count = 0`、`pool_failover_success_rate = 1.0`、`post_close_dangling_streams = 0`、`post_close_open_conns = 0`。

---

## 4. Phase 3 基线摘要（Go `x/net/http2.Framer` 帧级双向矩阵）

- 报告产物：`temp/http2-interop-phase3-report.json`
- 复现命令：
  ```bash
  scripts/interop/prepare_http2_interop_tools.sh
  cmake --build build --target http2_probe
  scripts/interop/http2_matrix.sh --peer go-framer --json temp/http2-interop-phase3-report.json
  ```
- 指标汇总：**53 / 53 PASS，Gate = PASS（D1–D8 全部 8 个 Domain 在 Server 与 Client 双向闭环覆盖）**：
  - **轴 A（Go `Framer` Client → 本项目 Server）**：`24 / 24 PASS`（覆盖坏 preface、0 字节 DATA+END_STREAM、动态 HPACK 表变更、HEADERS+3×CONTINUATION、200 大响应头 CONTINUATION、PADDED+PRIORITY 帧、多 cookie、超 `max_header_field_size` 返回 `GOAWAY(ENHANCE_YOUR_CALM)`、103→200 1xx、带 body 与无 body 纯 Trailers、经典 CONNECT、RFC 8441 Extended CONNECT 开关、128B 极小窗口、负窗口恢复、慢读背压、多流 RST 隔离、PING ACK、idle_timeout `GOAWAY(NO_ERROR)`、未知扩展帧忽略、`PUSH_PROMISE` 拒、`CONTINUATION` 插帧拒、半帧 TCP RST 恢复）。
  - **轴 B（本项目 Client / Pool → Go `Framer` Server）**：`29 / 29 PASS`（`client_conformance_pass_rate = 12/12 = 100%`；覆盖坏服务端响应、1 MiB 全双工 POST echo、0 字节 DATA+END_STREAM、动态 HPACK 表、PADDED+3×CONTINUATION、200 大请求头、超限响应头 `GOAWAY(ENHANCE_YOUR_CALM)`、畸形响应头 `RST_STREAM(PROTOCOL_ERROR)`、100+103→200 1xx、双向 Trailers、经典与 Extended CONNECT、128B 小窗口、负窗口恢复、`WINDOW_UPDATE(0)` 与溢出、动态 `MAX_CONCURRENT_STREAMS` 2→6、双端 RST 隔离、PING ACK、连接池 `GOAWAY` 优雅排空 2/2 在途 + 4/4 切新连接、`ENABLE_PUSH=1` 拒、ACK 前在途 `PUSH_PROMISE` HPACK 动态表同步 + `RST_STREAM(CANCEL)`、ACK 后 `PUSH_PROMISE` 拒、未知帧忽略、中途 TCP RST 无残留）。
  - **M3 负向错误精度分级**：
    - `negative_l1_safe_reject_rate` = **100%**（所有负向用例均安全拒绝，无误放行/崩溃/卡死）
    - `negative_l2_exact_error_code_rate` = **76.9%**（10 / 13 精确匹配错误码；3 项 L2 差异均属同一根因 `H2-BUG-03`）：
      - `C-D5-04-overflow`：期望 `GOAWAY(FLOW_CONTROL_ERROR)`，实际直接关闭 TCP（未发 `GOAWAY`）
      - `C-D7-04-framesize`：期望 `GOAWAY(FRAME_SIZE_ERROR)`，实际直接关闭 TCP（未发 `GOAWAY`）
      - `C-D7-04-idle`：期望 `GOAWAY(PROTOCOL_ERROR)`，实际直接关闭 TCP（未发 `GOAWAY`）
  - **M4 / M5 卫生指标**：`stream_integrity_mismatch_count = 0`、`flow_control_stall_count = 0`、`goaway_inflight_loss_count = 0`、`pool_failover_success_rate = 1.0`、`post_close_dangling_streams = 0`、`post_close_open_conns = 0`。
- **补充观察（与 `H2-BUG-03` 同源归档）**：
  - 上述 3 项 Client 侧 L2 差异（`C-D5-04-overflow`、`C-D7-04-framesize`、`C-D7-04-idle`）与 `H2-BUG-03` 共享完全相同的 `Http2Connection.cpp` 路径（直接返回 `IoErr::Invalid` 而未调用 `raise_connection_error(Http2ErrorCode::...)`），统一修复 `H2-BUG-03` 时可一并将 Client/Server 双向 L2 精确错误码率推至 **100%**。

---

## 5. 修复后全量双向验证基线（2026-12-02）

- 报告产物：`temp/http2-interop-full-report.json`
- 复现命令：
  ```bash
  cmake --build build --target fiber_tests http2_probe http2_hpack_probe
  scripts/interop/http2_matrix.sh --json temp/http2-interop-full-report.json
  ```
- **全量指标结果：74 / 74 PASS，Gate = PASS**：
  - `server_h2spec_tls_pass_rate`：**141 / 141 = 100%**（4 项 `PRIORITY` 预期豁免，0 失败）
  - `server_h2spec_h2c_pass_rate`：**141 / 141 = 100%**（4 项 `PRIORITY` 预期豁免，0 失败）
  - `client_conformance_pass_rate`：**12 / 12 = 100%**
  - `hpack_corpus_decode_rate`：**446 / 446 = 100%**（47,142 blocks）
  - `hpack_encode_roundtrip_rate`：**32 / 32 = 100%**（3,384 blocks）
  - `negative_l1_safe_reject_rate`：**100%**
  - `negative_l2_exact_error_code_rate`：**100%**（13 / 13 精确匹配 RFC 9113 错误码）
  - `stream_integrity_mismatch_count = 0`、`flow_control_stall_count = 0`、`goaway_inflight_loss_count = 0`、`pool_failover_success_rate = 100%`、`post_close_dangling_streams = 0`、`post_close_open_conns = 0`。

---

## 6. Phase 4 基线摘要（`Http2Connection` 重构 + ASan/UBSan/LSan 全量矩阵卫生检查）

- **结构重构**：移除 `Http2Connection::raise_connection_error`、`pending_error_raised_` 与 `pending_error_code_`，引入 8 字节私有 tagged union `Http2Connection::InboundResult`（`Continue` / `CloseWithGoaway(Http2ErrorCode)` / `CloseImmediate(common::IoErr)`），统一 `consume_read_buffer`、`consume_incoming_frame_payload`、全部 `handle_*_payload`、`discard_headers`、`apply_settings_parameter`、`apply_peer_initial_stream_window` 与 `pump_read` 的返回语义，在 `drive_io()` 单一退栈点收口 `GOAWAY` 与关闭逻辑，并补齐控制帧（`SETTINGS` / `PING` / `RST_STREAM` / `GOAWAY`）协议违例的精确 RFC 9113 错误码。
- **Sanitizer 门禁接入**：`scripts/interop/http2_matrix.py` 对全部 Server stderr、Client/Pool probe stderr 与 HPACK probe stderr 进行 `AddressSanitizer` / `LeakSanitizer` / `UndefinedBehaviorSanitizer` 扫描，并在 `metrics.m5_hygiene.sanitizer_error_count` 与 Gate 门禁中强制要求为 `0`。
- **报告产物**：`temp/http2-interop-asan-report.json`
- **复现命令**：
  ```bash
  cmake -S . -B build-asan -G Ninja \
    -DCMAKE_C_COMPILER=/usr/bin/clang-22 -DCMAKE_CXX_COMPILER=/usr/bin/clang++-22 \
    -DCMAKE_BUILD_TYPE=RelWithDebInfo -DFIBER_BUILD_APPS=OFF \
    -DCMAKE_C_FLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer" \
    -DCMAKE_CXX_FLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer" \
    -DCMAKE_EXE_LINKER_FLAGS="-fsanitize=address,undefined"
  cmake --build build-asan -j$(nproc) --target http2_probe http2_hpack_probe fiber_tests
  ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 \
    scripts/interop/http2_matrix.sh \
      --probe build-asan/example/http2_probe \
      --hpack-probe build-asan/http2_hpack_probe \
      --json temp/http2-interop-asan-report.json
  ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 \
    ctest --test-dir build-asan --output-on-failure -R 'Http2|Hpack|HttpClientServerInterop|fiber_ssl_free_check'
  ```
- **全量结果**：
  - **双向交叉验证矩阵（ASan + UBSan + LSan）**：**74 / 74 PASS，Gate = PASS**
    - `server_h2spec_tls_pass_rate`：**141 / 141 = 100%**
    - `server_h2spec_h2c_pass_rate`：**141 / 141 = 100%**
    - `client_conformance_pass_rate`：**12 / 12 = 100%**
    - `hpack_corpus_decode_rate`：**446 / 446 = 100%**（47,142 blocks），`hpack_encode_roundtrip_rate`：**32 / 32 = 100%**（3,384 blocks）
    - `negative_l1_safe_reject_rate`：**100%**，`negative_l2_exact_error_code_rate`：**100%**（`l2_mismatches = []`）
    - `stream_integrity_mismatch_count = 0`、`flow_control_stall_count = 0`、`goaway_inflight_loss_count = 0`、`pool_failover_success_rate = 100%`
    - `post_close_dangling_streams = 0`、`post_close_open_conns = 0`、`sanitizer_error_count = 0`
  - **单元测试（ASan + UBSan + LSan）**：**317 / 317 PASS**（0 内存错误、0 泄漏、0 未定义行为）。
