# HTTP/2 实现审查报告：成员变量生命周期、内存与 CPU 优化评估

## 1. 审查范围与总体评价

本次审查覆盖项目 HTTP/2 全部实现代码（约 14,100 行），涵盖四个子系统：

1. **核心连接与流状态机**：`Http2Connection`、`Http2Stream`、`Http2StreamTable`、`Http2Outbound`、`Http2OutboundHook`、`Http2CloseGate`、`Http2LocalStreamGate`、`Http2Protocol` 及 `HttpTransport` / `IoBuf` / `EventLoop` 交互层。
2. **HPACK / Huffman 与帧编解码**：`Http2HpackDecoder`、`Http2HpackDecodeTable`、`Http2HpackEncoder`、`Http2HpackStaticTable`、`Http2HpackTableEntryView`、`Http2HpackDiscardSink`、`Http2HpackEncoderIoBufWriter`、`Http2HeadersFrameEncoder`、`Http2DataFrameEncoder`、`Huffman`、`Http2HeaderDecodeUtil`。
3. **Server / Client 请求与 Exchange 层**：`ServerHttp2Request`、`Http2ServerConnection`、`ClientHttp2Request`、`ClientHttp2Exchange`、`Http2ClientConnection`、`Http2BodyRecvState`、`Http2HeaderBlockQueue`、`Http2SendAwaiter`、`Http2DataSendOps`。
4. **连接池与 Endpoint**：`Http2ConnectionPoolCore`、`Http2ConnectionPoolEntry`、`LocalHttp2ConnectionPoolSet`、`Http2PooledExchange`、`Http2Endpoint`、`Http2ConnectionRegistry`。

**总体评价**：核心架构设计克制且工程化程度高（per-loop 无锁分片、侵入式链表与嵌入式等待节点、零拷贝 `IoBuf` DATA 切片、编译期 HPACK 静态表与 SIMD/SWAR header 校验、热路径避免 `std::string`/`std::vector`/`std::function`）。但从 **成员变量生命周期、内存、CPU** 三个维度深入审计，仍存在一批高优先级正确性/安全隐患以及显著的性能优化空间。

---

## 2. 成员变量生命周期与正确性隐患

### 2.1 P0 — 严重缺陷（协议损坏、UAF、`noexcept` 终止、挂起与饥饿）

#### L-1. [已修复] `HEADERS` / `CONTINUATION` 空有效载荷传入未切片 `buf`（协议 Bug + 无效原子开销）
* **状态**：✅ **已修复**（`Http2Stream::on_headers_payload_recv` 改为 `(const std::uint8_t *, std::size_t)`，`consume_read_buffer` 0 长度帧统一传空 `IoBuf`，同时修复首 chunk 仅含 prefix 或 0 长度 `HEADERS` 后接 `CONTINUATION` 漏调 `block_start` 与 `BlockStartRejected` 后连接关闭边界，并补充 `Http2ConnectionTest` 6 个回归用例）。
* **位置**：`src/http/Http2Connection.cpp:400-406, 1214-1228, 1272-1286`，`src/http/Http2Stream.cpp:41-89`
* **根因**：
  1. 当 `deliver_len == 0` 且 `end_headers == true`（例如 0 长度 `HEADERS`/`CONTINUATION` 帧后紧跟同一 TCP read 中的下一帧，或带 padding 的末尾 chunk）时，调用 `stream->on_headers_payload_recv(deliver_len != 0 ? payload : buf, ...)` 会把未切片的 `buf` 传下去。而在 `consume_read_buffer` 中，0 长度帧构造的 `empty_view` 是 `read_buf.front() ? *read_buf.front() : kEmptyPayload`（当链上还有下一帧字节时 `empty_view.readable() != 0`）。`on_headers_payload_recv` 会直接把 `buf.readable_data()` 整段喂给 HPACK 解码器，污染动态表并导致协议解析错乱。
  2. `on_headers_payload_recv` 仅同步读取字节指针并立刻返回，却在每次 `HEADERS`/`CONTINUATION` 分片上调用 `buf.retain_slice(...)`，产生 2 次无意义的原子引用计数 RMW。
* **建议方案**：将 `Http2Stream::on_headers_payload_recv` 的入参由 `const mem::IoBuf &` 直接改为 `(const std::uint8_t *data, std::size_t len, ...)`，根除 Bug 并消除每次头帧解析的 `retain_slice` 开销。

#### L-2. [已修复] `~ClientHttp2Exchange()` 未取消未完成流，导致 `BufPool *pool_` 悬空 UAF
* **状态**：✅ **已修复**（将 `ClientHttp2Request` 合并为 `ClientHttp2Exchange::State` 并由其内部直接持有 `mem::BufPool`，同步移除外部 `BufPool &` 传参；补齐 `~ClientHttp2Exchange()` 与移动赋值的 `release_stream()` 自动对未完成附着流发送 `RST_STREAM(Cancel)`；同时移除误继承的 `common::NonMovable` 并压平客户端多余转发协程帧，补充 `Http2ConnectionTest` 3 个回归用例并通过 ASan 验证）。
* **位置**：`include/fiber/http/ClientHttp2Exchange.h:35`，`include/fiber/http/ClientHttp2Request.h:119`，`src/http/ClientHttp2Request.cpp:265-268`
* **根因**：
  * `ClientHttp2Exchange` 借用调用方传入的 `mem::BufPool &pool`（通常为栈对象），并将裸指针 `pool_` 交给 `ClientHttp2Request` 与 `Http2HeaderBlockQueue`。
  * `~ClientHttp2Exchange() = default;` 在调用方早退（超时、取消、协程销毁）时仅释放自己的 `Http2Stream::Lease`（`ref_count_` 从 2 降为 1），**不重置未完结的流**。
  * 调用方 `BufPool` 析构后，服务端响应 `HEADERS` 到达 `ClientHttp2Request::on_header_block_start()` → `response_header_recv_.allocate_node()` → `pool_->alloc(...)` 直接触发 **Use-After-Free**；同时泄漏对端并发流槽位与接收窗口缓冲。
* **建议方案**：在 `~ClientHttp2Exchange()` 及移动赋值覆盖旧 `stream_` 前，对尚未满足释放条件的附着流执行 `close_rst(Http2ErrorCode::Cancel, common::IoErr::Canceled)`；并在 `ClientHttp2Request` 的 `on_header_block_start` / `on_body` 入口拦截已中止/已解绑状态。

#### L-3. [已修复] `ServerHttp2Request::conn_` 与 `ClientHttp2Request::conn_` 冗余且在流解绑后悬空
* **状态**：✅ **已修复**（删除 `ServerHttp2Request::conn_` 与 `ClientHttp2Exchange::State::conn_`，将 `ClientHttp2Exchange` 加为 `Http2Stream` 友元并统一读取 `stream_.conn_`；移除 `ClientHttp2Exchange::State::read_body`/`read_header` 中阻断解绑后读取缓冲数据的死判空，调整写路径 `stream_.conn_ == nullptr` 检查至 `local_end_stream`/`abort_reason_`/`rst` 之后以保持错误码语义，`ClientHttp2Exchange::extended_connect_support()` 优先读 `stream_->conn_` 并回退至 `gate_->connection()`；补充 `Http2ConnectionTest` 2 个回归用例并通过 ASan 验证）。
* **位置**：`src/http/ServerHttp2Request.h:153`，`include/fiber/http/ClientHttp2Request.h:117`，`src/http/ClientHttp2Request.cpp:104-110`
* **根因**：`Http2Connection::detach_stream()` 与 `~Http2Connection()` 仅置空 `Http2Stream::conn_`，不会清空请求对象自身缓存的 `conn_`。由于 `Http2Stream::Lease` 允许请求对象比连接活得更久，连接销毁后调用 `ClientHttp2Exchange::extended_connect_support()` → `ClientHttp2Request::extended_connect_support()` 会解引用悬空 `conn_->peer_settings_received()`（UAF）；此外两文件中约 20 处 `if (conn_ == nullptr)` 均为失效防御。
* **建议方案**：删除 `ServerHttp2Request::conn_` 与 `ClientHttp2Request::conn_`，直接读取 `stream_.conn_`（二者已是 `Http2Stream` 的友元），既消除 UAF 又每流节省 8B。

#### L-4. [已修复] `LocalHttp2ConnectionPoolSet::AdminAwaiter` 取消 UAF、关闭竞态与多处 `noexcept` 抛异常分配
* **状态**：✅ **已修复**（`Http2ConnectionPoolCore` 新增侵入式 `DrainWaiter` 替代 `async::spawn`/`DetachedTask`；`LocalHttp2ConnectionPoolSet` 为 `clear_async` 引入引用计数 `ClearState` 与原子取消状态机、为 `shutdown_async` 在 `Slot` 内嵌零分配 `shutdown_op` 并让 leader 与 follower 统一等待 `shutdown_wg_.join()`、通过 `active_clear_ops_` + `shutdown_op_done_` 保证 `shutdown_async` 等待所有在途及已取消的 `clear_async` 分片结束，并将 `storage_` 改为 `new (std::nothrow)`；`Http2HpackDecoder::ensure_scratch_capacity()` 改为 `new (std::nothrow)`；新增侵入式引用计数 `detail::SharedHttpHandler` 替换 `Http2Endpoint`/`ServerRequestFactory`/`ServerHttp2Request` 中的 `std::make_shared` 并将 `Http2Endpoint::request_factory_` 改为 `std::optional`；补充 `LocalHttp2ConnectionPoolSetTest` 3 个回归用例并通过 ASan 验证）。
* **位置**：`src/http/LocalHttp2ConnectionPoolSet.cpp:13-135, 159-182`，`src/http/Http2HpackDecoder.cpp:366-380`，`src/http/endpoint/Http2Endpoint.cpp:25-35`
* **根因**：
  1. `AdminAwaiter` 驻留在 `clear_async()` / `shutdown_async()` 协程帧上且无析构函数；`await_suspend` 向其他分片 `EventLoop` 投递 `ops_[i]` 并 `spawn` 捕获裸 `this` 的 `DetachedTask`。协程在挂起期间被销毁会立即导致跨线程 UAF。
  2. `clear_async()` 未向 `shutdown_wg_`（或独立 admin WaitGroup）注册；并发 `shutdown_async()` 先完成并允许调用方析构 `LocalHttp2ConnectionPoolSet` 时，在途的 `clear_async` 后台任务仍会访问已销毁的 `Http2ConnectionPoolCore`。
  3. `Http2HpackDecoder::ensure_scratch_capacity()`（`make_unique<uint8_t[]>`）、`LocalHttp2ConnectionPoolSet`（`make_unique<Slot[]>` / `make_unique<ShardOp[]>`）、`Http2Endpoint::on_start()`（`make_shared`）在 `noexcept` 函数内使用抛异常分配，OOM 时直接 `std::terminate()`，违背项目无异常约定（且随后的 `if (!ptr)` 为死代码）。
* **建议方案**：为 `AdminAwaiter` 分配引用计数共享状态并在 `shutdown_async()` 中等待活跃 clear 结束；所有 `noexcept` 路径统一替换为 `new (std::nothrow)`。

#### L-5. [已修复] `Http2SendAwaiter::on_timeout` 在多批次写 `InFlight` 期间丢弃超时导致永久挂起
* **状态**：✅ **已修复**（`Http2SendAwaiter` 新增 `timed_out_` 标记，在 `on_timeout` 无法撤回 `InFlight` 批次时置位；`Http2Stream` 新增 `stop_outbound_continuation()`，在非终批 `on_send_done` 时立即清零 `outbound_kind_`/`outbound_pending_flow_controlled_bytes_`/`outbound_operation_` 并完成 `TimedOut`，防止 `on_stream_outbound_idle` 重入队后续批次；同步加固 `timeout <= 0`、同步路径 `complete()` 不无效 `post_local` 及 `cancel_queued_stream_send` 清零 pending 计数；补充 `Http2ConnectionTest` 3 个回归用例并通过 ASan 验证）。
* **位置**：`include/fiber/http/detail/Http2SendAwaiter.h:101-124`
* **根因**：`on_timeout()` 仅在 `stream_.cancel_queued_outbound()` 返回 `true` 时调用 `complete(TimedOut)`。当多批次 `Http2DataSendAllOp`（payload > 64 KiB 或被流控拆分）的 Batch 1 正处于 `InFlight` 状态时超时，`cancel_queued_outbound()` 返回 `false`，超时事件被直接丢弃且不再重挂定时器。Batch 1 完成后续传 Batch 2 若被窗口阻塞，协程将永久挂起。
* **建议方案**：在 `Http2SendAwaiter` 中增加 `bool timed_out_ = false;`；`on_timeout()` 无法撤回 `InFlight` 批次时置位 `timed_out_ = true`，在 `on_send_done` 收到非终批完成回调时立即中止续传并 `complete(TimedOut)`。

#### L-6. [已修复] `Http2ClientConnection::connect_impl` 挂起期间状态变更触发 `FIBER_ASSERT` 崩溃
* **状态**：✅ **已修复**（新增 `connecting_` 成员与 RAII `ConnectGuard` 拒绝并发 `connect()` 并在析构时断言 `!connecting_`；在 `TcpStream::connect` 与 `TlsTransport::handshake` 挂起恢复后均重检 `conn_.state() == State::Init`，已关闭时关闭临时 transport 并返回 `IoErr::Canceled`，延迟赋值 `local_addr_` 防止脏状态；补充 `Http2ClientConnectionTest` 3 个回归用例）。
* **位置**：`src/http/Http2ClientConnection.cpp:73-124`，`src/http/Http2Connection.cpp:190`
* **根因**：`connect_impl()` 仅在 `co_await TcpStream::connect` 前检查 `conn_.state() != State::Init`。挂起期间 `conn_` 仍为 `Init`：若此时调用 `shutdown()` 将连接置为 `Closed`，或发起第二次并发 `connect()`，恢复后执行 `conn_.start()` 会直接触发 `FIBER_ASSERT(state_ == State::Init)`。
* **建议方案**：增加 `bool connecting_ = false;` RAII 守卫拒绝并发 `connect()`，并在每次 `co_await` 恢复后重新检查 `conn_.state() == State::Init`，若已关闭则关闭临时 `transport` 并返回 `IoErr::Canceled`。

#### L-7. [已修复] `Http2ConnectionPoolCore` 三个池状态机缺陷（溢出死循环、全局满载饿死、漏入空闲链）
* **状态**：✅ **已修复**（新增饱和时间加法 `saturating_add()` 修复 `arm_expiry()`/`on_expiry()`/`retry_timer_` 溢出，`idle_timeout == milliseconds::max()` 跳过挂设定时器，`note_dial_failure()` 改为无溢出饱和倍增；新增 `global_waiter_count_`/`global_evicting_count_`/`global_eviction_` 与 `maybe_evict_idle_for_global()`，在全局上限满载拨号、活跃连接归还变空闲及等待者退出时按需驱逐空闲连接并避免过度驱逐与同组 0 容量自驱逐循环；在 `acquire()` 拨号成功且 `take_slot` 返回其他连接时补齐 `park_idle(*entry)`；补充 `Http2ConnectionPoolTest` 5 个回归用例）。
* **位置**：`src/http/Http2ConnectionPoolCore.cpp:283-287, 369-384, 617-632`
* **根因**：
  1. **定时器溢出空转**：`normalize_options` 允许 `idle_timeout == milliseconds::max()`，但 `arm_expiry()` 直接计算 `idle_since_ + options_.idle_timeout` 未做饱和/禁用判断，引发有符号溢出回绕到过去，`on_expiry` 立即触发并无限重挂形成 100% CPU 死循环（`note_dial_failure` 中 `backoff *= 2` 及 `now + retry_after` 也有类似边界风险）。
  2. **全局连接上限饿死**：当 `conn_total_ == max_connections_total` 但 `global_idle_` 非空时，`can_dial()` 直接返回 `false` 且从不主动驱逐空闲连接，新分组请求被迫阻塞到 `idle_timeout`（默认 60s）或超时。
  3. **新拨号连接脱离空闲管理**：`acquire()` 在 `guard.finish(true)` 后调用 `take_slot(*bucket)`；若新建 `entry` 处于 `Ready` 但 `capacity_cache_ == 0`（未进 `ready_`），而同组另一条连接 `E1` 在 `ready_` 中，`take_slot` 返回 `E1` 后直接 `co_return`，跳过 `park_idle(*entry)`，导致 `entry` 永久游离于 `global_idle_`、淘汰机制和超时回收之外。
* **建议方案**：
  1. `idle_timeout == milliseconds::max()` 时跳过 `arm_expiry()`，并对退避时间做饱和运算。
  2. 当等待者轮到拨号、受限于 `conn_total_ >= max_connections_total` 且 `!global_idle_.empty()` 时，触发 `retire(*global_idle_.front())`（配合在途驱逐计数避免过度驱逐）。
  3. 在 `acquire()` 中 `if (taken != entry && entry->state_ == EntryState::Ready && entry->active_leases_ == 0) park_idle(*entry);`。

---

### 2.2 P1 — 中等生命周期竞态、契约不一致与冗余状态（✅ 已全部修复）

| 编号 | 状态 | 位置 | 问题描述 | 修复说明 |
| :--- | :--- | :--- | :--- | :--- |
| **L-8** | ✅ 已修复 | `src/http/Http2Stream.cpp:327-347` | `on_outbound_hook_send_done` 调用 `notify_outbound_send_done` 时未持 `Lease`；此时 `hook.state_` 已为 `Idle` 且 `outbound_kind_` 已清零，若回调同步 `close_rst` 并释放外部 `Lease`，随后访问 `stream->conn_` 会 UAF。 | 在入口增加 `Lease held(stream);`，补充 `Http2StreamTest` 回归用例并通过 ASan 验证。 |
| **L-9** | ✅ 已修复 | `src/http/Http2HpackDecoder.cpp:16-30, 105-110` | `decode(..., end_block=true)` 结束后未清空 `ctx_`/`ops_`（残留指向已销毁 Request 的指针）；`max_dynamic_table_size_` 与 `decode_table_.storage_capacity()` 重复且 `release()` 不重置。 | 新增 `clear_sink()` 在 `end_block`、致命错误与 `release()` 时置空 `ctx_`/`ops_`；删除冗余 `max_dynamic_table_size_`，直接委派给 `decode_table_.storage_capacity()`；补充 `Http2HpackDecoderTest` 用例。 |
| **L-10** | ✅ 已修复 | `src/http/detail/Http2BodyRecvState.cpp:39-112`<br>`src/http/detail/Http2HeaderBlockQueue.cpp:38-108`<br>`include/fiber/http/detail/Http2SendAwaiter.h:52-61` | ① `BodyReadAwaiter`/`HeaderReadAwaiter` 在 `notify_waiter()` 后未取消 `timer_entry_`，同 tick 超时触发会用 `TimedOut` 覆盖已到达的数据或 abort；② 三处 awaiter 用 `timeout_.count() == 0` 判断即时超时，负值会跳过即时超时与定时器导致永久挂起。 | `notify_waiter()` 改为调用 `notify()` 立刻取消 `timer_entry_` 并解绑 `waiter_`；`BodyReadAwaiter`/`HeaderReadAwaiter` 均改为 `timeout_.count() <= 0`（`Http2SendAwaiter` 已在 L-5 修复）；补充 `Http2ReceiveAwaiterTest` 用例。 |
| **L-11** | ✅ 已修复 | `src/http/Http2ServerConnection.cpp:73-82` | `start()` 参数校验失败时连接保持 `Init`，`wait_closed()` 永久挂起，违背头文件“failed start 也安全”的契约。 | 仿照 `Http2ClientConnection::wait_closed()`，在 `conn_.state() == State::Init` 时直接返回 `IoErr::Invalid`；补充 `Http2ServerConnectionTest` 断言。 |
| **L-12** | ✅ 已修复 | `src/http/detail/Http2BodyRecvState.cpp:215-218`<br>`src/http/ServerHttp2Request.cpp:310-315` | `read_body` 在 `input_closed_`（对端已 `END_STREAM`）或 `abort` 后仍调用 `maybe_replenish_recv_window`，不仅发送无用 `WINDOW_UPDATE`，在连接关闭期间出错时还会丢弃已从 `queue_` 取出的最后一块 `out`。 | `read_body` 增加 `if (!input_closed_ && abort_reason_ == IoErr::None)` 守卫，`Http2Stream::maybe_replenish_recv_window` 跳过已结束/重置流，服务端丢弃路径在 `end_stream` 时直接返回 `None`；补充 `Http2StreamTest` 与 `Http2ServerConnectionTest` 用例。 |
| **L-13** | ✅ 已修复 | `src/http/Http2Connection.cpp:992-997, 2546` | `handle_data_payload` 在流接收窗口超限时已扣减 `conn_recv_window_remaining_`，但未调用 `maybe_replenish_connection_recv_window()` 且未置 `PayloadMode::Discard`；`maybe_enter_closing_from_draining()` 调用 `transition_state(Closing)` 后未像 `enter_closing()` 那样检查回调是否已同步转为 `Closed`。 | 补齐流窗口超限分支的 `PayloadMode::Discard` 设置、连接窗口回补与关闭态守卫；在 `maybe_enter_closing_from_draining()` 的 `transition_state(Closing)` 后检查 `state_ == State::Closed \|\| stop_sending_requested_`；补充 `Http2ConnectionTest` 用例。 |
| **L-14** | ✅ 已修复 | `src/http/Http2ConnectionPoolCore.cpp:403-416, 483-490`<br>`src/http/LocalHttp2ConnectionPoolSet.cpp:92-96` | ① `finish_dial(true)` 未取消组内已武装的 `retry_timer_`，多并发拨号场景下会阻塞后续拨号；② `release_slot` 在存在等待者时先 `park_idle`，在 `max_idle_total == 0` 或空闲满额时会立即误驱逐健康连接；③ `clear_async()` 调 `core.join()`，持续流量下永不返回（活锁）。 | `finish_dial(true)` 取消 `retry_timer_`；有合格等待者时跳过 `park_idle` 并在等待者离开/容量归零时通过 `park_unclaimed_idle()` 兜底回收防孤立；`Http2ConnectionPoolCore` 引入 `clear_epoch_` 按 epoch 排空，使 `LocalHttp2ConnectionPoolSet::clear_async()` 在持续新流量下按 epoch 返回；补充 `Http2ConnectionPoolTest` 与 `LocalHttp2ConnectionPoolSetTest` 用例。 |
| **L-15** | ✅ 已修复 | `src/http/Http2HpackEncoderIoBufWriter.cpp:71-76`<br>`src/http/Http2HpackEncoder.cpp:367-370`<br>`src/http/Http2PooledExchange.cpp:16-29` | ① `Http2HpackEncoderIoBufWriter::abort()` 未检查 `begun_`，可能误取消共享 `encoder_` 上另一个 writer 的块；② `append_bytes(nullptr, N)` 返回 `None` 会产出截断的 HPACK 块；③ `Http2PooledExchange::reset()` 在流 outbound 仍 `InFlight` 时立即归还 pool lease，造成短暂的并发流超额准入窗口。 | `Http2HpackEncoderIoBufWriter::abort()` 补 `if (!begun_) return;`；`Http2HpackEncoder::append_bytes` 对 `len != 0 && data == nullptr` 返回 `IoErr::Invalid`；在 `Http2PooledExchange.h/.cpp` 明确 `Http2LocalStreamGate` 并发准入兜底契约；补充 `Http2HpackEncoderTest` 用例。 |

#### 可清理的死字段与冗余状态（✅ 已全部清理）
* ~~`include/fiber/http/Http2Connection.h:86, 96, 491, 498, 500-501`：`Options::max_free_send_entries`、`Options::max_local_push_streams`（完全未用）；`peer_max_header_list_size_`、`local_goaway_last_stream_id_`、`peer_last_stream_id_`、`peer_goaway_error_code_`（只写不读）。~~（✅ 已清理）
* ~~`src/http/ServerHttp2Request.h:165-173`：`response_connection_mode_`（未使用）、`handler_done_`（只写不读）、`handler_started_`（与 `request_head_received_` 同步且等价）。~~（✅ 已清理）
* ~~`include/fiber/http/Http2HpackDecoder.h:112, 115`：`integer_prefix_max_`、`have_literal_name_`（无跨状态意义）。~~（✅ 已清理）
* ~~`include/fiber/http/Http2HpackDecodeTable.h:40, 53, 61`：`kInvalidSlot`、`slot_to_dynamic_index()`、`bytes_cap_`（与 `storage_cap_bytes_` 恒等）。~~（✅ 已清理）
* ~~`src/http/Http2HeadersFrameEncoder.h:30, 75, 79-80`：`current_frame_payload_limit_`（恒等于 `options_.max_frame_size`）、`begun_`/`finished_`（改用单字节 `State` 枚举）、`options_.hpack` 与 `encoder_.options_` 重复存储（改存 `FrameOptions`）。~~（✅ 已清理）
* ~~`include/fiber/http/ClientHttp2Exchange.h:25-34`：继承 `common::NonMovable` 却同时显式声明并实现了移动构造与移动赋值。~~（✅ 已在 L-2 清理）
* ~~`include/fiber/http/detail/Http2HeaderBlockQueue.h:18-24`：`HeaderNode` 通过 placement-new 分配在 `BufPool` 中且不调用析构函数，补充 `static_assert(std::is_trivially_destructible_v<HeaderNode>)`。~~（✅ 已补充）

---

## 3. 内存维度评估与优化点

### M-1. [已修复] [高收益] 多层纯转发协程帧造成高频 `::operator new` 堆分配
* **状态**：✅ **已修复**（`ClientHttp2Exchange` 的 `read_body`/`read_header`/`write*`/`send_request_header` 同步 `try_attach` 快速路径已在 L-2 一并压平；本次将 `Http2CloseGate::join()` 改为直接可 `co_await` 且满足 `SelectableAwaiter` 的嵌入式 `Http2CloseGate::JoinAwaiter`、`Http2ServerConnection::wait_closed()` 与 `Http2ClientConnection::wait_closed()`/`graceful_shutdown()` 直接返回 `JoinAwaiter`、`Http2Endpoint::serve_connection()` 改为非协程直转函数，彻底消除每条长连接 3 个常驻堆协程帧；将 `ServerHttp2Request::read_body()` 与 `write_all(buf, len, ...)` 改为非协程直转函数，并在 `ServerHttp2Request` 中引入嵌入式 `DeferEntry` 配合 `DetachedTask::start()` 替代每请求 `fiber::async::spawn` 的 `new SpawnTask`；补充 `Http2CloseGateTest` 与 `Http2ServerConnectionTest` 4 个回归用例并通过 ASan 验证）。
* **位置**：`src/http/ServerHttp2Request.cpp:461-465, 531-555`，`src/http/ClientHttp2Request.cpp:236-250`，`src/http/ClientHttp2Exchange.cpp:69-182, 211-244`，`src/http/endpoint/Http2Endpoint.cpp:76-132`，`src/http/Http2ServerConnection.cpp:80-82`
* **根因**：`CoroutinePromiseBase` 未接入对象池，每个协程调用独立向堆分配协程帧：
  * **Client 每次 `read_body` / `read_header`**：堆分配 **3 个协程帧**（`ClientHttp2Exchange` → `ClientHttp2Request` → `Http2BodyRecvState`/`Http2HeaderBlockQueue`），外层两级完全是 `co_return co_await` 转发。
  * **Client 无拥塞 `send_request_header`**：堆分配 **4 个协程帧**（`send_request_header` → `ensure_request_opened` → `gate_->attach` → `req->send_request_header`），未先走同步 `gate_->try_attach()`。
  * **Server 每次 `read_body` / `write_all(buf)`**：各多分配 **1 个冗余转发帧**。
  * **Server 每条长连接**：`Http2Endpoint::serve_connection`、`Http2ServerConnection::wait_closed`、`Http2CloseGate::join` **常驻 3 个冗余堆协程帧**直到连接断开。
  * **Server 每个请求**：`fiber::async::spawn(...)`（`src/http/ServerHttp2Request.cpp:268-270`）额外 `new SpawnTask` 直到 handler 退出。
* **优化方案**：
  1. 纯转发方法改为非协程函数直接 `return` 内层 `Task`（冷错误路径用极小静态错误 `Task` 辅助函数）。
  2. `Http2CloseGate` 暴露直接可 `co_await` 的 Awaiter 嵌入 `serve_http2` 帧，消除每连接 3 个常驻帧。
  3. `ClientHttp2Exchange::send_request_header` 先调用同步 `gate_->try_attach()`，将无拥塞开流从 4 帧降至 1~2 帧。
  4. 为 `ServerHttp2Request` 增加嵌入式 `DeferEntry` 启动 `DetachedTask`，每请求省 1 次 `new SpawnTask`。

### M-2. [已修复] [高收益] 静态 Huffman 解码表占 ~771 KiB（挤爆 L1/L2 Cache）与 256 个运行时重定位
* **状态**：✅ **已修复**（采用方案 A 将 `src/http/Huffman.cpp` 替换为 `consteval` 构建的 16-bit 压缩 **4-bit nibble DFA** `kNibbleDecodeTable[256][16]` + 32B `kEndingStateMask`，彻底移除 512 KiB `kRoot16DecodeTable`、256 个 `kByteDecodeRow` 全局符号及 256 个 `.data.rel.ro` 运行时重定位；`nm` 实测解码表由 ~771 KiB 降至精确 **8,192 B（8 KiB）**，并将 `cur_state` 缓存于寄存器局部变量消除 `dst` 别名访存；`HpackHuffmanTest` 14 项全绿）。
* **位置**：`src/http/Huffman.cpp:22-46, 331-354`
* **实测数据**（通过 `nm -C -S --size-sort build/http2_hpack_probe` 验证）：
  * `kRoot16DecodeTable`：`0x80008` = **524,296 B（512 KiB）**，其中每 64-bit 条目有 28 bit 未用（浪费 224 KiB）。
  * `kByteDecodeRow<0..255>`：256 个独立全局符号 × `1,028 B`（`bool output_overflow` 破坏 1024B 对齐）= **263,168 B（257 KiB）**。
  * `kByteDecodeTables`：`.data.rel.ro` 中 **2,056 B**，包含 **256 个运行时重定位指针**。
  * 总计 **~771 KiB**，远超典型 CPU L1d（32~48 KiB）和 L2（256~512 KiB）。
* **优化方案**：
  * 方案 A（推荐）：参考 Nginx / nghttp2 实现 **4-bit nibble DFA**，总表仅 **8 KiB**（缩小 ~96×，100% 驻留 L1d）。
  * 方案 B：若保留 8-bit 表，删除低命中率（~12.5%）的 512 KiB `kRoot16DecodeTable`，并将 256 行展平为单块 `constexpr PackedByteEntry[256][256]`（256 KiB，零重定位、去二级指针解引用）。

### M-3. [已修复] [高收益] `Http2HpackDecoder::scratch_` 冗余拷贝、永久峰值滞留与动态表预分配 8 KiB
* **状态**：✅ **已修复**（`Http2HpackDecoder::parse_string_data` 新增连续输入零拷贝直通路径，跨分片时按 256B 起步指数扩容且不 zero-fill，header block 结束及错误时自动释放 `> 4096 B` 的峰值 `scratch_`；`Http2HpackDecodeTable` 改为首次有效 `insert` 时懒分配并通过 `InsertStatus` 向上报告 OOM，`DynamicEntry` 去冗余 `entry_size`/`live` 并将 `name_hash` 缩为 `uint32_t`（`static_assert(sizeof == 20)`，由 32B → 20B）；`Http2HpackDiscardSink` 延迟物化索引名、对 `out == nullptr` 和静态名/原始值零分配零拷贝；补充 `Http2HpackDecodeTableTest`/`Http2HpackDecoderTest`/`Http2HpackDiscardSinkTest` 4 个回归用例并通过 ASan 验证）。
* **位置**：`src/http/Http2HpackDecoder.cpp:211-225, 366-380`，`src/http/Http2HpackDecodeTable.cpp:12-38`，`src/http/Http2HpackDiscardSink.cpp:23-112`，`src/http/Http2Connection.cpp:175-176`
* **根因**：
  1. `parse_string_data` 对所有字面量名称/值无条件走 `scratch_` 拷贝，哪怕 99%+ 情况下完整字符串就连续位于 `(pos, end)` 中；且 `ensure_scratch_capacity` 无指数扩容、zero-fill 且**连接存活期内永不释放/收缩**（单个大 Cookie 即可每连接永久钉死高达 64 KiB）。
  2. `Http2Connection` 构造时立即分配 `bytes_[4096]` + `entries_[128]`（2 次堆分配共 8 KiB），即便对端尚未建连或从不使用动态表（10 万连接即占 800 MB）。
  3. `Http2HpackDiscardSink` 在 `out == nullptr` 或静态表名称时仍完整分配 `IoBuf` 并物化字符串。
* **优化方案**：
  1. 在 `parse_string_data` 增加零拷贝直通路径（`string_received_ == 0 && available >= string_length_` 直接传 `pos`），仅跨分片时指数扩容 `scratch_`，并在 header block 结束时释放 `> 4096 B` 的 `scratch_`。
  2. `Http2HpackDecodeTable` 改为首次 `insert()` 时懒分配，并精简 `DynamicEntry`（去掉冗余 `entry_size`/`live`、将 `name_hash` 缩为 `uint32_t`，单条由 **32B → 20B**，128 条省 1.5 KiB）。
  3. `Http2HpackDiscardSink` 对 `out == nullptr` 仅做长度与 Huffman 合法性校验，零分配零拷贝。

### M-4. [已修复] [高收益] 出/入站 `IoBuf` 堆分配风暴与 64 KiB 读缓冲钉死
* **状态**：✅ **已修复**（`Http2OutboundEncodeTarget` 新增 `append_buf`/`append_prefix` 并将 `append_chain` 改为 O(1) 拼接；`Http2DataFrameEncoder` 优先 `try_prepend_headroom(9)`、多帧共享单块 `remaining_frames * 9` 头 slab、新增裸指针直写 `target.acquire(9 + frame_bytes)` 重载；`Http2DataSendAllOp`/`Http2DataSendSomeOp` 及 Server/Client `write_all(buf, len)` 全部直连裸指针编码消除临时 `IoBuf`/`IoBufChain`；`Http2HpackEncoder::append_string` 保留剩余 tailroom 走增量编码不再丢弃尾空间；`Http2Connection::Options::read_buffer_size` 默认对齐 `64 KiB - kIoBufControlBlockSize`、`Http2Connection::handle_data_payload` 对 `<= 256B` 小 DATA 切片紧缩避免钉死 64 KiB 读块、`TcpTransport::try_readv` 复用链尾 `unique()` tailroom；更新 `Http2HpackEncoderTest` 并补充 `Http2OutboundEncodeTargetTest` 2 个回归用例）。
* **位置**：`src/http/Http2DataFrameEncoder.cpp:56-68`，`src/http/detail/Http2DataSendOps.cpp:80-95`，`src/http/ServerHttp2Request.cpp:531-555`，`src/http/ClientHttp2Exchange.cpp:95-124`，`src/http/HttpTransport.cpp:136-154`，`include/fiber/http/Http2Connection.h:76`
* **根因**：
  1. **每 DATA 帧 malloc 9B `IoBuf`**：多帧发送时前帧 payload 占满 tail，后续每 16 KiB 帧调 `target.acquire(9, 9)` 均触发一次独立 `IoBuf::allocate(9)`（1 MiB body = 64 次堆分配）。
  2. **裸指针写路径额外分配与碎片化**：`Http2DataSendSomeOp`（raw ptr）和 `ServerHttp2Request`/`ClientHttp2Exchange` 的 `write_all(buf, len)` 强行 `IoBuf::allocate(len)` + `memcpy` + 临时 `IoBufChain`，把小响应拆成 2 个 `IoBufNode`/2 个 `iovec` 并耗尽 tailroom，阻断后续帧合并。
  3. **`Http2HpackEncoder::append_string` 丢弃 tailroom**（`src/http/Http2HpackEncoder.cpp:299-315`）：Huffman 编码长度略大于当前剩余 `output_len_` 时直接放弃尾空间另开新 `IoBuf`，尽管下方已有增量分段编码逻辑。
  4. **`TcpTransport::try_readv` 64 KiB 跨 size class 与切片钉死**：默认 `read_buffer_size = 64 * 1024`，加 `kIoBufControlBlockSize` (16B) 为 `65552B` 跨过 64 KiB allocator size class；每次 `try_readv` 无论是否 `WouldBlock` 或仅读几十字节都新分配 64 KiB；若其中有小 `DATA` 帧被 `retain_slice` 缓存在 `Http2BodyRecvState`，整块 64 KiB 将被钉死直到业务读走。
* **优化方案**：
  1. `Http2DataFrameEncoder::encode()` 对多帧预先一次性分配 `frame_count * 9` 共享头 slab 并切片，或优先尝试 `payload.try_prepend_headroom(9)`。
  2. 为 `Http2DataFrameEncoder` 增加裸指针直写重载，直接 `target.acquire(9 + frame_bytes, ...)` 连续写入；`Http2DataSendAllOp` 直接支持 `(const uint8_t *, size_t)`，小响应可零分配直接拼在 `HEADERS` 帧后。
  3. `Http2Connection::Options::read_buffer_size` 默认对齐为 `64 * 1024 - kIoBufControlBlockSize`，并在 `try_readv` 中复用链尾 `unique()` tailroom（或对极小滞留 DATA 切片做紧缩拷贝）。

### M-5. [已修复] [中高收益] 连接池无界滞留、丢弃体未释放与结构体布局
* **状态**：✅ **已修复**（`HttpConnectionBucketIndex` 在 `size_ == 0` 时缩容回 `initial_slot_capacity_`（默认 0）；`Http2ConnectionPoolCore` 为 `free_bucket_head_`/`free_entry_head_` 增加 `min(max_connections_total, 64)` 上限、`acquire(..., 0ms)` 轮询模式先 `bucket_index_.find()` 不建空桶，并将冷字段 `options_` 移至类末尾聚集热字段；`ServerHttp2Request` 在 `discard_request_body_` 模式下于 `set_io(nullptr)` 后立即调用 `exchange_.release_request_memory()` 并跳过丢弃态 trailers 存储；将 ~56B 瞬态 HPACK 块解码字段上移至 `Http2Connection::InboundHeaderDecodeState` 并重排 `Http2Connection`/`Http2Stream`/`Http2SendAwaiter` 消除对齐空洞、`Http2DataSendSomeOp` 改为 `union`；补充 `HttpConnectionBucketIndexTest`/`Http2ConnectionPoolTest`/`Http2ServerConnectionTest` 3 个回归用例并通过 ASan 验证）。
* **连接池无界内存滞留**（`src/http/HttpConnectionBucketIndex.cpp:166-278`，`src/http/Http2ConnectionPoolCore.cpp:229-265, 320-341`）：
  * `HttpConnectionBucketIndex::Slot` 单槽 **312 B** 且永不缩容，`free_bucket_head_` 与 `free_entry_head_`（每项内嵌 ~1.2 KB `Http2ClientConnection`）均无上限。瞬时高基数上游目标可在 16 shard 上永久滞留上百 MB。
  * `acquire(..., 0ms)` 轮询未命中时会先 `get_bucket()` 分配插入（可能触发 rehash）再立即回收。
  * **优化**：限制 freelist 上限（如 `min(max_connections_total, 64)`），在 `size_ == 0` / `clear()` 时缩容 `HttpConnectionBucketIndex`；`poll` 模式先查 `bucket_index_.find()`。
* **丢弃请求体时未释放 `HttpExchange` 内存**（`src/http/ServerHttp2Request.cpp:342-352`）：handler 结束但客户端仍在上传时置 `discard_request_body_ = true`，却未调用 `exchange_.release_request_memory()`（且后续 trailers 仍会写入 `exchange_.pool_`）。应在 `set_io(nullptr)` 后立即调用 `release_request_memory()` 并跳过丢弃态 trailers 存储。
* **结构体瘦身与 Cache Line 优化**：
  * 每连接同时仅解码一个头块（RFC 9113 §6.10），将 `ServerHttp2Request` / `ClientHttp2Request` 中约 **56 B** 的瞬态 HPACK 块解码字段（`pending_name_*`、`current_header_list_size_`、`header_block_reject_` 等）上移至 `Http2Connection`。
  * `Http2ConnectionPoolCore`（`include/fiber/http/Http2ConnectionPoolCore.h:146-162`）将 ~200 B 的冷字段 `options_` 移到类末尾，使 `loop_`、`shutdown_`、`bucket_index_`、`global_idle_`、`conn_total_` 聚集在同一 cache line。
  * 重排 `Http2Connection`、`Http2Stream`、`Http2SendAwaiter` 成员消除对齐空洞；`Http2DataSendSomeOp` 将互斥的 `chunk_` 与 `buf_` 改为 `union`。

---

## 4. CPU 维度评估与优化点

### C-1. [已修复] [高收益] `EventLoop` 定时器二叉堆高频抖动
* **状态**：✅ **已修复**（`Http2Connection::arm_read_timer`/`on_read_timer` 与 `arm_write_timer`/`on_write_timer` 改为 Nginx 式懒更新定时器，正常收发及短暂写背压/写进展路径 0 次堆操作，到期回调内按真实 deadline 校验并按需重挂；`Http2ServerConnection` 新增 `idle_since_` 成员并改为懒更新空闲定时器，使用 `loop_->now()` 替代 TLS `EventLoop::current().now()`，串行 `0 → 1 → 0` 请求 0 次堆操作；同步更新并补充 `Http2ServerConnectionTest` 用例）。
* **位置**：`src/http/Http2Connection.cpp:594-605, 679-712`，`src/http/Http2ServerConnection.cpp:35-53`
* **根因**：
  1. `Http2Connection::drive_io()` 在**每一次 I/O 泵循环**末尾都无条件调用 `arm_read_timer()` 与 `arm_write_timer()`，对 `EventLoop::timers_` 二叉堆执行 `remove + insert`（`O(log N)` × 2），即使本次是纯写操作（`last_inbound_at` 未变）或写阻塞无进展（deadline 未变）。
  2. `Http2ServerConnection::sync_idle_timer()` 在串行 RPC 场景下每个请求 `0 → 1 → 0` 活跃流都做 2 次堆操作（并额外调用 `EventLoop::current().now()` TLS 查询）。
* **优化方案**：采用 Nginx 式**懒更新定时器**——只挂一次定时器，到期回调内检查 `now - last_inbound_at < timeout`（或 `now - idle_since_ < idle_timeout_`），若未超时则按差值重挂一次。正常收发路径实现 **0 次定时器堆操作**；`sync_idle_timer` 改用 `loop_->now()`。

### C-2. [已修复] [高收益] 多核 False Sharing 与跨核 `shared_ptr` 原子争用
* **状态**：✅ **已修复**（`LocalHttp2ConnectionPoolSet::Slot` 改为 `alignas(max(64, alignof(Http2ConnectionPoolCore)))` 并静态断言 `alignof(Slot) >= 64 && sizeof(Slot) % 64 == 0`；`detail::SharedHttpHandler::Control` 改为 `alignas(64)` 并新增 loop-affine 非原子引用计数工厂 `create_local()`，`Http2EndpointWorker` 每 worker 独立持有本地 `SharedHttpHandler` 与 `ServerRequestFactory`，彻底消除多核缓存行伪共享与每请求跨核原子 RMW）。
* **位置**：`include/fiber/http/LocalHttp2ConnectionPoolSet.h:62-64`，`src/http/ServerRequestFactory.cpp:17-22`，`src/http/ServerHttp2Request.h:155`
* **根因**：
  1. `LocalHttp2ConnectionPoolSet::Slot` 仅按 `alignof(Http2ConnectionPoolCore)`（8B）对齐，相邻 EventLoop 分片共享同一 64B 缓存行，多核并发 acquire/release 产生持续伪共享。
  2. `Http2Endpoint` 全局共享唯一的 `ServerRequestFactory`，每次创建 `ServerHttp2Request` 都按值拷贝 `std::shared_ptr<const HttpHandler>`，导致全核高频请求在同一控制块上执行原子 `fetch_add` / `fetch_sub` 缓存行乒乓。
* **优化方案**：`Slot` 改为 `struct alignas(64) Slot`；`ServerRequestFactory` / `HttpHandler` 改为每 worker 独立副本或与 worker 生命周期绑定，消除每请求跨核原子操作。

### C-3. [已修复] [高收益] HPACK / Huffman 编解码热路径扫描次数与间接调用削减
* **状态**：✅ **已修复**（`Http2HeaderDecodeUtil` 新增 `len <= 640` 栈缓冲单遍 Huffman 解码与单遍无分支拷贝+哈希+lowercase-tchar 校验，并通过 `Http2HpackDecoder::FieldView` 将预计算 `name_hash`/`flags` 透传至 `Http2HpackDecodeTable::insert_with_status`；`Huffman.cpp` 新增 4-cache-line `kBitLengths`、去除冗余 `keep_low_bits()`、编码热路径采用 32-bit `std::byteswap` 批量写、解码快路径采用合并非法位检测与无分支双字节写；`Http2HpackEncoder` 引入 `output_uncommitted_` 批量 `commit()` 与单字节/变长整数直写；`Http2HpackDecodeTable` 去除 `% entry_cap_` 硬件除法并改用 `2 * storage_cap_bytes_` 回绕环形缓冲彻底消除 `compact_bytes()`；`ServerHttp2Request::commit_field` 改为 `name_hash` `switch` 分发、删除死 `transfer-encoding` 分支并将 `exchange_.version_` 初始化移入构造函数；`Http2HpackDecoder::Ops` 改传 `const TableEntryView &` 且 `resolve_index()` 直接写入输出参数；`Http2HpackStaticTable::StaticEntry` 利用 1B padding 存 `group_len` 消除首轮自比较与多余二次探测；补充 `HpackHuffmanTest`/`Http2HpackDecodeTableTest`/`Http2HpackEncoderTest` 回归用例）。
* **双遍 Huffman 解码 + 名称 4~6 遍扫描**（`src/http/detail/Http2HeaderDecodeUtil.cpp:25-105`，`src/http/ServerHttp2Request.cpp:649-788`，`src/http/ClientHttp2Request.cpp:413-552`，`src/http/Http2HpackDecoder.cpp:297-303`）：
  * 每个 Huffman 字符串执行 2 遍完整 DFA（先算长再解码）；字面量名称额外执行 `http_header_name_hash`（含无用的 `A-Z` 分支）+ `classify_http2_header_name`；动态表插入时 `Http2HpackDecoder` 又丢弃了 `FieldView::name_hash`，导致 `Http2HpackDecodeTable::insert()` 重算 hash + 重做整字段校验。
  * **优化**：对 `len <= 640`（`decoded_len <= 1024 B`）采用**栈缓冲单遍解码**，融合 hash 与 lowercase-tchar 校验；`decode_table_.insert()` 接收预计算的 `name_hash` 与 `flags`。
* **Huffman 内层循环微架构优化**（`src/http/Huffman.cpp:367-489, 506-557`）：
  * 解码循环中 `uint8_t *dst` 与 `HpackHuffmanDecodeState &state` 别名迫使编译器每字节访存，需将 `state.state`/`state.ending` 缓存到局部变量；去 `emit_count` 不可预测分支（快路径无条件 2B/4B 写 + 推进偏移）。
  * 编码循环移除完全多余的 `keep_low_bits()`，快路径攒满 32-bit 用 `bswap32` 一次写入 4 字节；长度扫描改用紧凑的 `uint8_t kBitLengths[256]`（4 cache lines vs 当前 32 cache lines）。
* **`Http2HpackEncoder` 批量 `commit()`**（`src/http/Http2HpackEncoder.cpp:255-387`）：
  * 当前每编码一个常规头触发 ~5 次间接 `output_ops_->commit()` → `IoBufChain::commit_tailroom()`（单头块 30~50 次）以及反复 `scratch[8]` 零初始化与 `memcpy`。
  * **优化**：在编码器内累计 `output_uncommitted_`，仅在 `ensure_output()` 切缓冲及 `finish_block()` 时批量刷一次 `commit()`；单字节与变长整数在 `output_len_ >= 8` 时直接写入 `output_dst_`。
* **`Http2HpackDecodeTable` 去硬件除法与去 `compact_bytes()`**（`src/http/Http2HpackDecodeTable.cpp:105-185`）：
  * 将 `% entry_cap_` 替换为无分支条件减法（或 2 次幂掩码）；将 `bytes_cap_` 扩大为 `2 * storage_cap_bytes_`（默认 4K 表仅 +4 KiB）并支持头部回绕，数学上彻底消除 `compact_bytes()` 的 `memmove` 与 `O(N)` 偏移更新。
* **高频重复计算小项**：
  * `ServerHttp2Request::commit_field`（`src/http/ServerHttp2Request.cpp:881-893`）：已有 `name_hash` 却调单参 `pseudo_header_map().get(name)` 导致每请求 4 个伪头全部重哈希 + 大小写无关比较；应直接用 `name_hash` 查表或 `switch` 分发。同时删除 `apply_regular_header_policy` 中已前置拦截的 `transfer-encoding` 死分支，并将 `exchange_.version_ = HttpVersion::HTTP_2_0` 移至构造函数初始化一次。
  * `Http2HpackDecoder::Ops`（`include/fiber/http/Http2HpackDecoder.h:40-41`）：48B 的 `TableEntryView` 改为 `const TableEntryView &` 传递；`resolve_index()` 直接写入输出参数。
  * `Http2HpackStaticTable::find()`（`src/http/Http2HpackStaticTable.cpp:150-205`）：利用 `StaticEntry` 剩余的 1B padding 存 `group_len`，消除首轮自比较以及对 47 个唯一常规头的多余二次探测。

### C-4. [已修复] [中高收益] 连接池调度、链操作与系统调用冗余
* **状态**：✅ **已修复**（`Http2ConnectionPoolCore` 维护活跃桶链 `active_bucket_head_` 与全局等待拨号 FIFO 队列 `global_wait_head_`，`clear()`/`min_active_epoch()` 仅遍历活跃桶、`wake_global_waiters()` 实现 O(1) 公平轮转唤醒消惊群；`wake_waiters()` 按可用槽位批量唤醒且 `acquire()` 保持 `waiter.dialing_` 至取槽后避免 `finish_dial` 误早退；`on_capacity()` 在非 `Ready` 态跳过无效唤醒；`Http2BodyRecvState::read_body` 对 `max_bytes >= queued_bytes` 改为 O(1) `std::move(queue_)`；`Http2SendAwaiter::await_ready` 对 `timeout <= 0` 通过 `outbound_arm_status()` 直接完成不再入队触发无效 `io_pump`；`Http2ClientConnection::connect_impl` 复用 `transport->local_addr()` 消除重复 `::getsockname()`；`LocalHttp2ConnectionPoolSet::acquire` 改按 `const &` 传 `HttpConnectionGroupKey`；`Http2ConnectionPoolCore::shutdown_requested()` 改用 `memory_order_relaxed`；补充 `Http2ConnectionPoolTest` 回归用例）。
* **`wake_all_groups()` / `clear()` 全表扫描与惊群**（`src/http/Http2ConnectionPoolCore.cpp:561-594, 638-649`）：按 312B 步长扫描峰值 `slot_capacity_`，且全局上限释放 1 槽时唤醒全部 K 个分组造成惊群和低槽位饥饿。维护活跃桶链表与等待拨号 FIFO 队列，实现 O(1) 公平轮转唤醒。
* **`wake_waiters()` 串行 1-by-1 唤醒**（`src/http/Http2ConnectionPoolCore.cpp:364-416, 576-587`）：新 H2 多路复用连接建连后有 16~100 个可用槽位，却每次仅唤醒 1 个等待者（且 `acquire` 在 `finish_dial` 前置 `waiter.dialing_ = false` 导致 `finish_dial` 误早退），应仿照 `Http2LocalStreamGate::wake_waiters` 按可用槽位批量唤醒。
* **`refresh_capacity()` 重复校验**（`src/http/Http2ConnectionPoolCore.cpp:447-455`）：同一函数内连调两次 `local_stream_attach_status()`（单次完整请求累计 8 次），第 2 次可直接复用 `status == IoErr::None`；`on_capacity` 在非 `Ready` 态跳过 `wake_waiters`。
* **重复链表遍历**：
  * `Http2DataFrameEncoder::append_frame`（`src/http/Http2DataFrameEncoder.cpp:70-74`，`src/http/Http2Outbound.cpp:83-93`）：两次 `take_prefix` 遍历链 4 遍，为 `Http2OutboundEncodeTarget` 增加 `append_prefix(IoBufChain &, size_t)`（且 `append_chain` 直接调 `chain_->append_chain`）可减半遍历。
  * `Http2BodyRecvState::read_body`（`src/http/detail/Http2BodyRecvState.cpp:211-214`）：当 `max_bytes >= queue_.readable_bytes()` 时直接 O(1) `out = std::move(queue_)`，省去 `take_prefix` 两遍遍历。
* **`Http2SendAwaiter` 同步路径无效队列操作**（`include/fiber/http/detail/Http2SendAwaiter.h:50-148`）：`complete()` 在 `handle_` 为空（`await_ready` 同步路径）时仍 `post_local` 再在 `await_resume` 中 `cancel`；`timeout <= 0` 时先入队触发无效 `io_pump` 再撤回。应仅在 `handle_` 非空时 `post_local`，且 `timeout <= 0` 不入队不调度。
* **建连重复系统调用与大键拷贝**：`Http2ClientConnection::connect_impl` 与 `TcpTransport/TlsTransport::create` 对同一 fd 调用两次 `::getsockname()`（`src/http/Http2ClientConnection.cpp:87-120`，`src/http/HttpTransport.cpp:74`）；`LocalHttp2ConnectionPoolSet::acquire` 非协程包装按值传递 296B `HttpConnectionGroupKey`，改为 `const &` 省 1 次 296B 拷贝；`shutdown_requested()` 在热路径可改用 `memory_order_relaxed`。

---

## 5. 已做得很好的设计（改造时需保持）

* **零拷贝入站 DATA 交付与 `IoBufNodePool`**：入站 DATA 直接切片入队，链节点复用 per-loop 空闲链表。
* **编译期 HPACK 静态表索引与预分类标记**：128 槽开放定址 `kNameIndex`（2 个 cache line）、编译期 `name_hash` 与 `flags` 预计算，静态条目零拷贝零校验；常规 header 值校验已有 SSE2 / NEON / SWAR 加速。
* **出站头部零拷贝帧头预留与几何增长**：`Http2HeadersFrameEncoder` 直接在 `Http2OutboundEncodeTarget` 尾空间预留 9B 帧头并按 `1K → 2K → 4K → 8K` 增长，支持失败 `rollback()`。
* **连接池同步快速路径与侵入式设计**：`try_acquire()` 无协程帧分配、单全局惰性空闲定时器、LIFO 优先复用热连接让冷连接自然淘汰、`Http2ConnectionPoolEntry` 原位构造 `Http2ClientConnection`、`Http2ServerConnection` 嵌入协程帧并通过侵入式 `Http2ConnectionRegistry` 管理。
* **`HttpHeaders` 懒分配桶表**：无 trailers 的请求不触发 `request_trailers_` 的内存池分配。

---

## 6. 建议落地路线图

### Phase 0（P0 — 正确性与生命周期安全，优先合入，✅ 已全部完成）
1. ~~`Http2Stream::on_headers_payload_recv` 改为 `(const uint8_t *, size_t)`（修复空/padding 帧 HPACK 污染 Bug + 消除 `retain_slice`）。~~（✅ 已完成）
2. ~~`~ClientHttp2Exchange()` 及移动赋值自动取消未完结流防 `BufPool` UAF；移除 `ServerHttp2Request::conn_` / `ClientHttp2Request::conn_` 改用 `stream_.conn_`。~~（✅ 已完成）
3. ~~修复 `Http2SendAwaiter::on_timeout` 多批次丢超时~~（✅ 已完成）、~~`Http2ClientConnection::connect_impl` 挂起竞态~~（✅ 已完成）、~~`Http2Stream::on_outbound_hook_send_done` 缺 `Lease`~~（✅ 已完成）。
4. ~~修复 `LocalHttp2ConnectionPoolSet::AdminAwaiter` 取消 UAF 与关闭竞态，全量清除 `noexcept` 内的 `make_unique` / `make_shared`。~~（✅ 已完成）
5. ~~修复 `Http2ConnectionPoolCore` 的 `arm_expiry` 溢出、`can_dial` 空闲饿死、`acquire` 漏 `park_idle`~~（✅ 已完成），~~以及 `Http2ServerConnection::wait_closed` / `BodyReadAwaiter` / `HeaderReadAwaiter` 边界问题~~（✅ 已完成）。

### Phase 1（P1 — 核心内存与 CPU 性能红利，✅ 已全部完成）
1. ~~`Http2Connection` 与 `Http2ServerConnection` 定时器改懒更新，消除热路径二叉堆抖动。~~（✅ 已完成）
2. ~~`LocalHttp2ConnectionPoolSet::Slot` 加 `alignas(64)` 消伪共享；解决 `ServerRequestFactory` 跨核 `shared_ptr` 原子争用。~~（✅ 已完成）
3. ~~消除纯转发协程帧（Server/Client `read_body`/`read_header`/`wait_closed`/`serve_connection`/`try_attach` 快速路径 + 嵌入式 `ServerHttp2Request` 启动）。~~（✅ 已完成）
4. ~~`Http2HpackDecoder` 增加零拷贝直通路径、透传 `name_hash`/`flags` 至动态表、懒分配动态表并收缩峰值 `scratch_`。~~（✅ 已完成）
5. ~~Huffman 单遍栈解码 + 消除 512 KiB `kRoot16DecodeTable` 与 256 运行时重定位（或切换 8 KiB nibble DFA）+ 循环去别名/去 `keep_low_bits`；`Http2HpackEncoder` 批量 `commit()`。~~（✅ 已完成）
6. ~~`Http2DataFrameEncoder` 批量/headroom 帧头 + 裸指针直接写入 `target` + 单遍 `take_prefix`。~~（✅ 已完成）

### Phase 2（P2 — 长尾延迟与大规模并发治理，✅ 已全部完成）
1. ~~`Http2HpackDecodeTable` 改 2× 环形缓冲消除 `compact_bytes()`、去 `%` 除法、`DynamicEntry` 瘦身（32B → 20B）；`Http2HpackDiscardSink` 跳过无效物化。~~（✅ 已完成）
2. ~~`HttpConnectionBucketIndex` 与连接池 freelist 加收缩/上限、改 O(1) 等待拨号队列与按槽位批量唤醒。~~（✅ 已完成）
3. ~~`ServerHttp2Request` 丢弃体时调用 `exchange_.release_request_memory()`；瞬态解码 scratch 上移至 `Http2Connection`；清理死字段与结构体 padding。~~（✅ 已完成）
4. ~~`TcpTransport::try_readv` 扣除 16B `ControlBlock` 并复用链尾 tailroom。~~（✅ 已完成）
