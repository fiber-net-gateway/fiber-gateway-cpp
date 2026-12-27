# QUIC 子系统深度审查与优化建议报告

- **审查日期**：2026-12-24
- **审查范围**：`include/fiber/quic/`（26 个头文件）与 `src/quic/`（34 个源文件），共 25,956 行代码，及直接交互的 `src/net/detail/DatagramFd.cpp`、`src/common/mem/IoBuf*.cpp`、`src/common/json/JsonEncode.cpp`
- **审查方式**：基于当前代码库从零进行的一阶源码审查与编译期结构体布局实测（未参考历史审计报告）
- **审查维度**：正确性与安全、成员变量生命周期与所有权、CPU 热路径性能、内存占用与布局
- **状态更新**：2026-12-27（P0 1.1–1.12f、2.2 全部 7 项、3.1–3.7 全部 CPU 热点项与 4.1–4.3 全部内存优化项均已修复/落地；其余 2.1.4 项待后续落地，下文逐项标注状态）

---

## 0. 核心数据结构实测基线与总览

在当前构建配置（x86_64 Linux，C++23）下对核心 QUIC 类型执行编译期 `sizeof` / `alignof` 实测，结果如下：

| 类型 | 实测 `sizeof` | 对齐 | 关键内存构成与主要冗余 |
| --- | ---: | ---: | --- |
| `QuicConnection` | **9,776 B** → **7,520 B** → **7,016 B** → **5,976 B**（QLOG=0；QLOG=1 为 **5,984 B**） | 8 | 4.1 全部优化项均已落地（累计 **-3,800 B / -38.9%**）：握手状态外置至 `unique_ptr<QuicHandshakeState>` (8 B)、4.2 压降 `application_space_` (1,104 B)、`options_` 解耦与字段紧凑重排、`QuicTlsSession` 瘦身 (104 B)、`QuicPath` 压缩 (192 B×3 全内联，`QuicPathManager` 664 B)、`QuicConnectionId` 去 `hash_` (21 B) + 侵入式链表索引（`QuicConnectionIdIndex` 48 B / `QuicStatelessResetTokenIndex` 32 B / `QuicRemoteConnectionIdSlot` 80 B）、4 个低频连接定时器合一为单 `lifecycle_timer_entry_`、`QuicApplicationCrypto::next_read_key_` 改为按需惰性分配 (`1,872 B`) |
| `QuicPacketNumberSpace` | **1,024 B** → **1,296 B** → **1,120 B** → **1,104 B** | 8 | `ack_ranges[32]` (512 B) + `pure_sent_acks[8]` (128 B) + `ack_frame` (128 B) + `crypto_recv` (88 B，已收窄) + `sent_packets` (32 B) + 3×ECN (72 B) + 链表/标量/padding；已移除 `sending_frames`/`sent_frames`/`sent_acks[16]`；**Initial + Handshake 已迁入 `QuicHandshakeState` 握手确认后整块释放** |
| `QuicApplicationCrypto`（原 `QuicCryptoState`） | **2,528 B** → **2,456 B** → **1,872 B** | 8 | 纯 1-RTT 加密与 Key Update：2×`QuicPacketProtectionKeys` (1,184 B) + 2×`AES_KEY` (496 B) + 2×secret (96 B，原地推进 `read_secret_` 保证 RFC 9001 §6.5 前向安全) + `unique_ptr` `next_read_key_`/`previous_read_key_` (16 B，按需分配) + `QuicKeyEpochState` |
| `QuicHandshakeState` / `QuicHandshakeCrypto`（原 `QuicTransientCryptoBlock`） | **7,936 B** → **7,584 B** → **7,552 B** / **5,104 B**（无对象池） | 8 | 合并 6×`QuicProtectionKeySlot`（已合并 `early_read`/`early_write` 为单 `early_key`，-848 B）+ `initial_space` (1,104 B) + `handshake_space` (1,104 B) + 握手期字段（含 3×21 B `QuicConnectionId`）；按需 `new (std::nothrow)`，握手确认且瞬态密钥清空后直接 `delete`（已删除 `QuicCryptoBlockPool`） |
| `QuicPathManager` / `QuicPath` | **824 B** → **688 B** → **664 B** / **248 B** → **200 B** → **192 B** | 8 | 保持 3 条 `QuicPath` 全部内联（576 B，零堆分配）+ `TimerEntry` (56 B) + `armed_expires_`；`QuicPath` 已完成窄化与零 padding 重排，并随 `QuicConnectionId` 瘦身再降 8 B/路径 |
| `QuicTlsSession` | **216 B** → **104 B** | 8 | `engine_` 已改为静态分派单指针 `HandshakeBase*`（-8 B），`resumption_master_` + `post_buf_` 已外置至按需分配的 `PostHandshakeState*`（服务端稳态零分配，-104 B） |
| `QuicStream` | **368 B** → **360 B** → **320 B**（QLOG=0/1 均为 320 B） | 8 | `QuicDataReassembler` 88 B + `QuicStreamRecvQueue` 144 B（消除 `stop_terminal_` 8 B padding 与首成员 `NonCopyable/NonMovable` 空基类碰撞 8 B）+ `QuicStreamSendQueue` 80 B（去冗余 `final_size_` + `active_extent_count_` 收窄为 `uint32_t`）+ `QuicStream` 移除非 QLog 死成员 `recv_state_` 并紧凑重排（§4.3 已全部落地） |
| `QuicOutputFrame` / `QuicSentPacket` | **176 B** → **128 B** / **64 B**（`27a1ab41`） | 8 | `QuicFrameType` 降至 `uint8_t`、剥离已发包字段、4 KiB 页对齐 31 帧 Slab 池；在途跟踪改为 64 B `QuicSentPacket` + 2^N 64 B 对齐连续环缓冲 `QuicSentPacketRing`（32 B 内联） |
| `QuicPacketHeader` / `QuicInputFrame` | **176 B** → **152 B** → **144 B** / **96 B** → **88 B**（`27a1ab41`） | 8 | `QuicPacketHeader` 随 `QuicConnectionId` 瘦身并紧凑重排至零 padding 144 B（§4.3）；`QuicInputFrame` 随 `QuicFrameType` 收窄省 8 B；3.5 已改为引用出参 + `NoInit` 按活跃字段写入 + 1-RTT 原地加密（`d7da2807`） |
| `QuicUdpEndpoint` | **46,968 B** → **38,752 B**（QLOG=0；QLOG=1 为 **38,768 B**） | 8 | 内联 `QuicSendScheduler` 批发送缓冲（`f2d3605c`）+ `recv_slots_[16]` (1,408 B) + 内联 `net::UdpSocket`；`stateless_rate_` 改为仅服务端 `init()` 按需堆分配且 `QuicStatelessPeerBucket` 压至 24 B（6,168 B，客户端零分配，§4.3）；DCID 与 Reset Token 路由已改为随机种子动态侵入式哈希表；另含 **1.125 MiB 堆收发缓冲** |
| `QuicQlogTrace` | **8,920 B** → **≤256 B**（`27e30626`） | 8 | 已移除每连接 `FixedRecordSink` (8,216 B) 与 `json::Generator` (584 B)，改为借用 `thread_local` 8 KiB 缓冲的直写 JSON 格式化器 |
| `QuicQlogFrameSummary` | **136 B** → **64 B**（`f2d3605c`） | 8 | 已改 `union Payload` 压至 64 B，TX/RX 改为按需借用 `thread_local` 暂存区的 `QuicQlogFrameCollector`，零热路径栈清零 |
| `QuicQlogAsyncWriter::Chunk` | **16,424 B** → **16,384 B**（`27e30626`） | 8 | 嵌入 32 B `OpNode` 头并收窄数据区至 `16384 - kChunkHeaderSize`（`static_assert(sizeof == 16384)`），消除 2^N 分配器 32 KiB 向上取整浪费与 16 KiB 零初始化 |

### 全局问题优先级总览

| 优先级 | 类别 | 核心问题摘要 |
| --- | --- | --- |
| **P0**（已全部修复） | 内存安全 / 并发 | `QuicPacketNumberSpace::on_packet_received` 间隙分裂 16 B 越界写 + 颠倒区间伪造 ACK（`469e82b6`）；`QuicStreamSendQueue::mark_failed` 合并后 UAF/遍历 free-list（`db948090`）；`QuicQlogAsyncWriter::submit_close` 并发 `::close(fd)` 与 `::write(fd)` 导致 FD 复用串写（`b12d6fa3`） |
| **P0**（已全部修复） | 生命周期 / 死锁 | `QuicStream::try_read`/`read`/`reset` 漏调 `try_release_stream` 导致流泄漏与 `MAX_STREAMS` 耗尽（`1e1ff4d5`）；`detach_from_connection` 孤立等待协程且 `WriteAwaiter` 无法摘链（`a4fbf293`）；`QuicUdpEndpoint::start()` 忽略 `io_pump_again_` 致读死锁（`1a9c1229`）；`QuicPathManager::arm_validation_timer` 每包推迟到期定时器致路径验证/PMTUD 饿死（`ca735b9c`） |
| **P0**（已全部修复） | 协议 / `noexcept` | `recv_max_stream_data_frame` 复活已退役对端双向流（`193fe309`）；`drop_ack_ranges()` 为死代码致 `ack_ranges` 永久饱和在 32（`ba964509`）；单一 `reset_packet_number_` 致迁移后 `in_flight` 永久泄漏（`ba964509`）；`handle_peer_stateless_reset` 触发 Stateless Reset 反射（`ba964509`）；`version_information` 反转 `owner` 校验（`ba964509`）；`finish_handshake` 提前置 `result_taken_`（`ba964509`）；`noexcept` 中调用抛异常的 `make_unique`/`std::vector`/`std::thread`（`1984080c`） |
| **P1**（CPU 已全部落地） | CPU 热路径 | `qlog_frames[64]` 8.5 KiB 栈清零与 `flush_connection` / `DatagramFd` 批清零及空转第二轮已落地（`f2d3605c`）；`handle_ack_range` 已随 `QuicSentPacketRing` 升级为 O(1)/O(log N)（`27a1ab41`）；`QuicStreamSendQueue::mark_acked`/`mark_failed` 与 `QuicDataReassembler::insert` 退化已全部优化（`97291428`）；3.5 收发包 `IoBuf` 复用/单 STREAM 零 CAS/内联 Varint/1-RTT 原地加密/流查表与合并发送/单协程读已全部落地（`d7da2807`）；3.2 Timer 批内合并 + `idle`/`keepalive` 惰性时间戳 + `loss`/`validation` 去重已全部落地；3.4 DCID/ResetToken 128-bit 随机种子动态侵入式哈希表 + `hash_stateless_peer` 加种子已全部落地 |
| **P1** | 生命周期与内存滞留 | 非 TLS 告警关闭时滞留 `QuicTlsSession` 握手引擎与 `post_buf_` 已通过 `release_on_close()` 解决（`f363d338`；`handshake_`/`initial_token` 已于 `cac88222` 落地）；`original_dcid_index` 握手后永不注销；`QuicUdpEndpoint::close()` 对象池滞留已解决（`QuicCryptoBlockPool` 移除 `cac88222`，`output_frame_pool_` Slab 化并 `trim_empty()` `27a1ab41`）；QLog 异步关闭 16 KiB `Chunk` 哨兵已替换为 32 B `OpNode` 并合并 `flush+close`（`27e30626`） |
| **P2**（CPU 已全部落地） | CPU 深度优化 | Varint 内联编解码、单遍帧编码、`QuicPacketHeader`/`QuicInputFrame` 出参零拷贝、1-RTT 原地加密与 `QuicStream::read()` 单协程帧已全部落地（§3.5，`d7da2807`）；`QuicPacer` 128 位整数与批内 pacing、`QuicCongestion` `w_est`/RTT/`cubic_time`/ACK 缓存、`QuicLossRecovery` PTO 封顶与 RFC 9002 门控已全部落地（§3.6，`b396c785`）；未认证 Initial 预验签后再建连、`QuicToken`/Retry/HMAC 上下文复用、接收槽步长错位与 Linux `UDP_GRO`、QLog 异步 `::open()`/直写 JSON/批写 `writev` 已全部落地（§3.7，`27e30626`） |
| **P2**（已全部落地） | 内存瘦身 | `QuicConnection` 9,776 B 已全部完成 4.1 瘦身降至 **5,976 B**（-38.9%，含握手外置 + 4.2 空间瘦身 + 4.1 布局/索引/定时器/惰性 `next_read_key_`）；`QuicSentPacket` 64 B 环缓冲 + 128 B `QuicOutputFrame` Slab 池已落地（`27a1ab41`）；`QuicQlogTrace` 8,920 B → ≤256 B、`Chunk` 精准对齐 16,384 B 且解耦活跃暂存/排队配额与空闲缓存上限；`QuicStream` 368 B → **320 B**（QLOG=0/1 一致）、`QuicStreamTable` 滞回缩容与单遍 `erase_if`、`QuicPacketHeader` 176 B → **144 B**、`QuicClientCacheKey` 88 B → **80 B**、`QuicUdpEndpoint` 46,968 B → **38,752 B**（`stateless_rate_` 仅服务端按需分配、单桶 24 B）已全部落地（§4.3） |

---

## 一、P0 严重缺陷：内存安全、死锁、生命周期与协议正确性（已全部修复）

### 1.1 `QuicPacketNumberSpace::on_packet_received` 间隙分裂越界写 + 颠倒区间伪造 ACK —— **[已修复，commit `469e82b6`]**
- **类别**：内存安全 / 协议正确性
- **位置**：`src/quic/QuicPacketNumberSpace.cpp:355-383`
- **问题分析**：
  当乱序包 `pn < base` 严格落入第 `i` 个 gap 内部（`gs < pn < ge`）时：
  ```cpp
  const std::uint64_t new_gap = ge - pn - 1;
  r.gap = pn - gs - 1;
  const std::uint32_t insert_pos = i + 1;
  if (ack_range_count < kQuicMaxAckRanges) {
      ++ack_range_count;
  }
  if (ack_range_count > insert_pos) {
      std::memmove(&ack_ranges[insert_pos + 1], &ack_ranges[insert_pos],
                   sizeof(QuicAckRange) * (ack_range_count - insert_pos - 1));
  }
  ack_ranges[insert_pos].gap = new_gap;
  ack_ranges[insert_pos].range = 0;
  ```
  此处存在两个严重缺陷：
  1. **结构体缓冲区越界写（16 B）**：当 `ack_range_count == kQuicMaxAckRanges`（32）且 `i == 31` 时，`insert_pos == 32`。第 381–382 行写入 `ack_ranges[32].gap` 与 `ack_ranges[32].range`，越界 16 字节直接覆盖紧邻成员 `ecn_counters.ect0` 和 `ecn_counters.ect1`。
  2. **所有 `i` 的分裂顺序全部颠倒**：`ack_ranges` 按包号降序排列（索引 `0` 最大，索引越大包号越小）。新收到的单包 `{pn}` 对应上侧间隙 `ge - pn - 1`、`range = 0`，应放在位置 `i`；原区间 `old_range` 与下侧间隙 `pn - gs - 1` 应后移到 `i + 1`。当前代码反放，导致 ACK 帧**确认从未收到过的包号**并**丢弃已收到的包号**（例如已收 `{10}` 和 `{1,2}` 时再收 `pn=7`，会构造出确认 `{4,5}` 与 `{1}`、丢失 `{2}` 和 `{7}` 的错误 ACK）。
- **优化/修复建议**：
  先保存 `old_range = r.range`。若 `i + 1 < kQuicMaxAckRanges`，递增 `ack_range_count`（上限 `kQuicMaxAckRanges`），若 `ack_range_count > i + 2` 则 `memmove(&ack_ranges[i + 2], &ack_ranges[i + 1], ...)`，然后设 `ack_ranges[i + 1] = {.gap = pn - gs - 1, .range = old_range}`、`ack_ranges[i] = {.gap = ge - pn - 1, .range = 0}`；若 `i == kQuicMaxAckRanges - 1`，直接覆写 `ack_ranges[i] = {.gap = ge - pn - 1, .range = 0}`（前置第 360 行已发出强制 ACK 保护旧区间）。

---

### 1.2 `QuicStreamSendQueue::mark_failed` 合并后解引用已释放节点（UAF / Free-List 遍历） —— **[已修复，commit `db948090`]**
- **类别**：生命周期 / 内存安全
- **位置**：`src/quic/QuicStreamSendQueue.cpp:410-426, 500-525`
- **问题分析**：
  ```cpp
  while (cur != nullptr) {
      mem::IoBufNode *next = cur->next;   // 合并前提前缓存 next
      ...
      if (cur->state == Inflight && cur->offset >= offset && extent_end <= end) {
          cur->state = Ready;
          ...
          try_merge_with_next(cur);       // 若 next 是同存储 Ready 切片，会调用 pool_->release(next)！
      }
      cur = next;                         // 下一轮直接解引用已被 release/delete 的 next！
  }
  ```
  当大块写入经 `encode_stream_frame` 切分为 `Inflight` MTU 切片 + 同 backing `IoBuf` 的 `Ready` 剩余切片，随后触发丢包或 `WouldBlock` 回滚（`rollback_send_datagram`）时，`try_merge_with_next(cur)` 必然合并并调用 `pool_->release(next)`：
  - 若 `IoBufNodePool` 缓存已满（`>= 1000`），`release` 直接 `delete next`，下一轮立即 **堆 UAF**；
  - 若未满，`next` 挂回全局 `free_head_`，`cur = next` 将导致循环沿着整个空闲链表遍历。
- **修复建议**：
  `try_merge_with_next(cur)` 不会释放 `cur` 本身，循环末尾直接推进 `cur = cur->next;`；同时加上 `if (cur->offset >= end) break;` 早停。

---

### 1.3 `QuicConnection::recv_max_stream_data_frame` 复活已退役对端双向流 + 误拒已关闭本地流 —— **[已修复，commit `193fe309`]**
- **类别**：生命周期 / 协议正确性
- **位置**：`src/quic/QuicConnection.cpp:2170-2221, 2416-2446`
- **问题分析**：
  ```cpp
  QuicStream *stream = find_stream(frame.id);
  if (stream == nullptr) {
      if (is_peer_stream(frame.id) && is_bidirectional_stream(frame.id)) {
          if (peer_stream_exceeds_advertised_limit(frame.id)) { ... }
          auto created = get_or_create_peer_stream(frame.id); // 未检查 is_gone_peer_stream！
  ```
  1. 当对端发起的双向流（如 stream 0）已完成并退役（`window.opened_count == 1`，`streams_.find(0) == nullptr`）后，若网络乱序到达迟到的 `MAX_STREAM_DATA(0)`：`recv_max_stream_data_frame` 未检查 `is_gone_peer_stream(frame.id)`；进入 `get_or_create_peer_stream(0)` 后，`can_accept_peer_stream(0)` 因 `sequence (0) < opened_count (1)` 返回 `true`，随后 `lower = std::min(from_seq, target_seq) = 0`，`create_peer_stream(0)` **将已退役流重新创建并回调给应用层**，造成流复活、重复计数与资源泄漏。
  2. 对已退役的本地流收到迟到 `MAX_STREAM_DATA`，第 2441 行直接返回 `IoErr::Invalid`，导致当前包处理中断（而 RFC 9000 §19.10 要求忽略已关闭流的 `MAX_STREAM_DATA`）。
- **修复建议**：
  在 `stream == nullptr` 分支中：对端流先检查 `if (is_gone_peer_stream(frame.id)) return {};`；本地流检查 `stream_sequence(frame.id) < stream_sequence(next)` 则静默 `return {};`，仅对尚未打开的未来本地流返回 `StreamStateError`。

---

### 1.4 `QuicStream::try_read` / `read` / `reset` 未触发流退役，导致流泄漏与 `MAX_STREAMS` 耗尽 —— **[已修复，commit `1e1ff4d5`]**
- **类别**：生命周期 / 内存泄漏
- **位置**：`src/quic/QuicStream.cpp:210-247, 502-532, 712-733`
- **问题分析**：
  - `ready_for_connection_release()` 要求 `recv_queue_.finished()`（`has_final_size_ && next_read_offset() == received_end_offset_`）与发送侧排空同时成立。
  - 当带数据的 FIN 帧到达时，`recv_stream_frame()` 调用了 `try_release_stream()`，但此时应用尚未读完数据，`finished()` 为 `false`。随后应用调用 `try_read()` / `read()` 读至 EOF，使 `finished()` 变为 `true`，但两处**均未调用 `conn_->try_release_stream(*this)`**。同理，`QuicStream::reset()` 清空发送队列后也未调用 `try_release_stream()`。
  - 伴生缺陷：`try_read()`/`read()` 在第 217/237 行先判断 `if (!attached_to_connection_) return Invalid;`，导致对端 0 字节 FIN 单向流（在 `recv_stream_frame` 已被自动退役 detach）在应用首次 `read()` 时误报 `IoErr::Invalid` 而非 EOF（`0` + `complete`）。
- **影响**：只要应用未在 EOF 后显式补调 `stream.close()`，所有对端单向流及先写完后读完的双向流将永久滞留在 `QuicStreamTable`，耗尽默认 128 个 `MAX_STREAMS` 并发额度，并阻塞 `GracefulClosing` 直至 30s 超时。
- **修复建议**：
  1. 在 `try_read()`、`read()`、`reset()` 末尾保存返回值后，若 `conn_ != nullptr && !conn_->terminal_closing()` 则调用 `conn_->try_release_stream(*this)`（调用后不再访问 `this`）。
  2. 在 `try_read()`/`read()` 中，若 `recv_queue_.finished()` 为真，允许在 `!attached_to_connection_` 时直接标记 `out.mark_complete()` 并返回 `0`。

---

### 1.5 `QuicStream::detach_from_connection` 孤立等待协程且 `WriteAwaiter` 无法摘链 —— **[已修复，commit `a4fbf293`]**
- **类别**：生命周期 / 协程安全
- **位置**：`src/quic/QuicStream.cpp:121-127, 188, 779-788`；`src/quic/QuicConnection.cpp:659, 3089-3100`
- **问题分析**：
  - `QuicConnection::on_early_data_rejected()` 直接调用 `retire_stream(*early_stream)` -> `detach_from_connection()`，跳过 `close()`。
  - `detach_from_connection()` 直接置 `conn_ = nullptr`，既未唤醒 `write_waiter_` 和 `recv_queue_` 的 `read_waiter_`，也未触发 `mark_send_aborted()`。
  - 更严重的是，`WriteAwaiter::detach_from_connection_window()`（第 123 行）写成：
    ```cpp
    if (self.stream_ == nullptr || self.stream_->conn_ == nullptr || !self.peer_data_wait_link_.linked()) {
        return;
    }
    self.stream_->conn_->cancel_peer_data_wait(self);
    ```
    一旦 `conn_` 已置空，即使超时/析构触发 `detach()` 也直接跳过 `unlink_self()`，使已销毁/完成的 `WriteAwaiter` 节点残留于 `QuicConnection::peer_data_wait_anchor_`，在 `~QuicConnection()` 触发断言失败或野指针访问。
  - 此外，`~QuicStream()` 缺少 `FIBER_ASSERT(write_waiter_ == nullptr);`。
- **修复建议**：
  1. `detach_from_connection_window()` 仅判断 `if (self.peer_data_wait_link_.linked()) self.peer_data_wait_link_.unlink_self();`（无需访问 `conn_`）。
  2. `detach_from_connection()` 在置空 `conn_` 前唤醒 `write_waiter_`、停止/唤醒未完成的 `recv_queue_` 并调用 `mark_send_aborted()`。
  3. 在 `~QuicStream()` 补加 `FIBER_ASSERT(write_waiter_ == nullptr)`。

---

### 1.6 `QuicUdpEndpoint::start()` 忽略 `io_pump_again_` 导致永久读死锁 —— **[已修复，commit `1a9c1229`]**
- **类别**：生命周期 / 死锁
- **位置**：`src/quic/QuicUdpEndpoint.cpp:561-583, 895-914`；`src/net/detail/DatagramFd.cpp:745-748`
- **问题分析**：
  `sync_socket_callbacks()` 在 `socket_->read_ready()` 为 `true` 时**不会注册读回调**，仅置 `read_ready_ = true; io_pump_again_ = true;` 依赖调用方启动 pump。但 `start()` 调用 `sync_socket_callbacks()` 后仅检查 `if (send_scheduler_.has_work() && !write_blocked_)`，完全未检查 `io_pump_again_`。若 `start()` 前调用过 `recv_once()`（令 `rwfd_` 保持 `Ready`），端点会陷入“未注册读回调且无 pump 调度”的永久读挂起。
- **修复建议**：
  在 `start()` 中改为 `if (io_pump_again_ || (send_scheduler_.has_work() && !write_blocked_)) { io_pump_again_ = false; schedule_io_pump(); }`。

---

### 1.7 `QuicUdpEndpoint::build_send_datagram` 缺失 `rollback_encoded()` 孤立 `sending_frames` —— **[已修复，commit `16753073`]**
- **类别**：生命周期 / 状态一致性
- **位置**：`src/quic/QuicUdpEndpoint.cpp:2320-2326`
- **问题分析**：
  多级别合包循环中，若前一级别（如 Initial）已将帧移入 `sending_frames`，下一级别调用 `generate_ack_frame_into_pending()` 失败（例如 `NoMem`）时直接 `return std::unexpected(...)`，漏掉了其他所有错误分支都执行的 `rollback_encoded()`；同时 `generate_ack_frame_into_pending()` 在检查 `keys.ready()` 和 `min_packet_len` 之前执行，可能浪费 `IoBuf` 或遗留陈旧 `ack_frame`。
- **修复建议**：
  将 `keys.ready()` 与 `min_packet_len` 检查前置到 `generate_ack_frame_into_pending()` 之前，并在其失败分支补齐 `rollback_encoded()`。

---

### 1.8 `QuicQlogAsyncWriter::submit_close` / `stop` 并发关闭 FD 引发 FD 复用串写与 Chunk 永久泄漏 —— **[已修复，commit `b12d6fa3`]**
- **类别**：并发安全 / 生命周期 / 内存泄漏
- **位置**：`src/quic/QuicQlogFileSink.cpp:213-228, 270-338, 340-393, 530-534`
- **问题分析**：
  1. **并发 `::close(fd)` 与 `::write(fd)` 竞态**：`stop()` 在锁内设置 `stopping_ = true` 后解锁并 `worker_.join()`。此时后台 `writer_loop()` 仍在批量写出该 `fd` 的历史 chunk；若并发到达 `submit_close()`，它看到 `stopping_ == true` 后置 `run_inline = true`，在调用线程立即 `write_all_fd(fd)` 并 `::close(fd)`。后台线程仍在对同一 `fd` 执行 `::write()`，不仅乱序/报 `EBADF`，在 Linux 立即复用 fd 号时会把 QLog JSON **写入无关业务 socket/文件**。
  2. **停机后 16 KiB Chunk 永久泄漏**：`stop()` 在 join 后清空 `free_head_`；此后任何 `submit_chunk`/`submit_close` 看到 `stopping_ == true` 仍将非临时 chunk 挂回 `free_head_`，析构再次调 `stop()` 因 `if (stopping_ && !worker_.joinable()) return;` 直接返回，永久泄漏。
  3. **析构顺序无断言**：`~QuicQlogDirectoryFactory()` 未断言 `active_traces_.load() == 0`，先于连接销毁将造成 `async_writer_`/`&active_traces_` 悬垂 UAF。
- **修复建议**：
  在 `worker_` 未退出前，禁止 `submit_close()` 绕过队列直接 `::close(fd)`（仍按 FIFO 投递给 `writer_` 顺序收尾，或仅允许在 `worker_` 已退出后 inline close）；`stopping_` 且 `worker_` 已退出后直接 `delete` 归还的 chunk，析构中无条件释放 `free_head_`；在 `~QuicQlogDirectoryFactory()` 增加 `FIBER_ASSERT(active_traces_.load(std::memory_order_acquire) == 0)`。

---

### 1.9 `QuicPathManager::arm_validation_timer` 每包推迟到期定时器导致路径验证/PMTUD 饿死 —— **[已修复，commit `ca735b9c`]**
- **类别**：生命周期 / 正确性 / CPU
- **位置**：`src/quic/QuicPathManager.cpp:736-772`；`src/quic/QuicUdpEndpoint.cpp:2050`
- **问题分析**：
  `handle_receive_result()` 在**每个收到的数据报**后都会调用 `connection.paths().arm_validation_timer()`。该函数无条件 `cancel()` 已在堆中的 `validation_timer_entry_`，再将 `left = path.expires - now` 钳制为 `>= 1ms` 并重新 `post_at(now + left)`。当某条路径已到达超时点（`path.expires <= now`），只要连接持续收包（>1 pkt/ms），定时器就会被不断取消并推迟到 `now + 1ms`，`on_validation_timer` **永远无法触发**，彻底饿死路径验证超时与 PMTUD 探测。
- **修复建议**：
  在 `QuicPathManager` 中缓存当前已武装的绝对超时 `armed_expires_` 与活跃非 Idle 路径计数：无非 Idle 路径时 O(1) 返回；已武装且新最早超时 `>= armed_expires_` 时直接返回不重插；仅在出现更早超时或原路径被释放/变 Idle 时更新堆；已过期（`earliest <= now`）应投递 `loop_.now()`（0 延迟）而非 `+1ms`。

---

### 1.10 包内/合包间路径槽位失效与 `find_path_by_remote_cid_sequence` 漏改 `active_` CID —— **[已修复，commit `c6959001`]**
- **类别**：生命周期 / 正确性
- **位置**：`src/quic/QuicPacketProcessor.cpp:312-318, 561-681, 1034-1059`；`src/quic/QuicPathManager.cpp:145-189`；`src/quic/QuicConnection.cpp:3337-3368`
- **问题分析**：
  1. **槽位中途被释放**：`process_decoded_packet` 开头绑定 `result.path = *bound_path`，随后帧循环中若 `NEW_CONNECTION_ID` 的 `retire_prior_to` 触发 `retire_remote_connection_id` -> `path_manager_.free(*path)`，该槽位被析构并重建为 `allocated=false`。但帧循环后续的 `PATH_CHALLENGE`、握手验证（`result.path->validated = true`）、迁移、以及合包尾包对 `aggregate.validated_path` 的使用均未复核该槽位是否仍存活且 `seqnum` 匹配。
  2. **迁移后 CID 退役漏改活跃路径**：当迁移复用原 CID 时，`paths_[0]`（`Backup`）与 `paths_[1]`（`Active`）共享同一 `remote_connection_id_sequence`。`find_path_by_remote_cid_sequence()` 只返回第一个命中的 `paths_[0]`，`retire_remote_connection_id` 判定 `path != active_` 后仅释放 `paths_[0]` 就发出 `RETIRE_CONNECTION_ID`，**导致 `active_` 继续使用已退役的 DCID**（违反 RFC 9000 §5.1.2）。
- **修复建议**：
  1. 在 `retire_remote_connection_id` 中优先检查 `active_` 是否绑定该 `sequence`，若是则换绑新 CID 并释放同序非活跃路径；否则释放所有绑定的非活跃路径。
  2. 在 `process_decoded_packet` / `quic_process_datagram` 中记录绑定时的 `path->seqnum`，在帧循环后与 `quic_apply_receive_result` 前核验 `path->allocated && path->seqnum == bound_seqnum`。

---

### 1.11 `noexcept` 函数内调用可抛异常 STL API（OOM/线程失败触发 `std::terminate()`） —— **[已修复，commit `1984080c`]**
- **类别**：生命周期 / 异常安全（违反仓库禁用异常规范）
- **位置**：
  - `src/quic/QuicUdpEndpoint.cpp:529-536, 545-549, 613`（`QuicUdpEndpoint::init_internal`）
  - `src/quic/QuicTlsSession.cpp:565, 1147`（`init_client`, `handle_new_session_ticket`）
  - `src/quic/QuicQlogFileSink.cpp:172-174`（`QuicQlogAsyncWriter` 构造函数）
- **问题分析**：
  1. `QuicUdpEndpoint::init_internal() noexcept` 使用 `std::make_unique` 分配 `socket_` 与 1.125 MiB 缓冲（OOM 抛 `std::bad_alloc` -> `std::terminate()`，随后的判空是死代码；且 `make_unique<uint8_t[]>` 强行 zero-fill 约 288 个内存页）。并且当 `socket_->bind()` 失败时调用 `close()`，因 `!initialized_ && !socket_->valid()` 在第 613 行直接早退，**导致 1.125 MiB 缓冲与 `server_admission_enabled_ = true` 在未初始化对象上泄漏**。
  2. `QuicTlsSession::init_client() noexcept`（第 565 行 `hs->resumption_identity = session->identity`）与 `handle_new_session_ticket() noexcept`（第 1147 行 `state.identity.assign(...)`）均在 `noexcept` 中向 `std::vector` 分配内存。
  3. `QuicQlogAsyncWriter(Options) noexcept` 直接构造 `std::thread`，`pthread_create` 失败时抛 `std::system_error` 直接崩溃。
- **修复建议**：
  - `QuicUdpEndpoint` 将 `socket_` 改为内联成员，收发缓冲用 `new (std::nothrow) std::uint8_t[N]`（不零初始化），并添加独立 `reset_init_state()` 彻底回滚失败的 `init_internal()`（同时重置全部 7 个统计计数）。
  - `QuicTlsSession` / `TlsSessionState::identity` 改用 `mem::IoBuf` 或 `nothrow` 缓冲区。
  - `QuicQlogAsyncWriter` 改为两阶段初始化 `bool start() noexcept`（内部用 `pthread_create`）。

---

### 1.12 其他 P0 协议与状态机缺陷 —— **[已全部修复，commit `ba964509`]**
| 编号 | 状态 | 位置 | 缺陷详情与修复建议 |
| --- | --- | --- | --- |
| **1.12a** | 已修复 | `src/quic/QuicUdpEndpoint.cpp:2619-2622`<br>`src/quic/QuicAckHandler.cpp:252-254`<br>`src/quic/QuicLossRecovery.cpp:265-270` | **`drop_ack_ranges()` 成为死代码**：`commit_send_datagram` 在入队 `sent_frames` 之前就把所有 `Ack`/`AckEcn` 帧提前 `release_frame` 了，导致 `QuicAckHandler` 中按已确认 ACK 裁剪旧区间的逻辑和 `QuicLossRecovery` 中丢 ACK 重发逻辑**永远不会触发**。任何丢包后 `ack_ranges` 永久饱和在 32 段，触发持续强制 ACK 与每包堆分配 `IoBuf`。<br>**修复**：在 `QuicPacketNumberSpace`（或紧凑 `QuicSentPacket`）中用 16 项环形记录 `{sent_pn, ack_largest}` 追踪发出的 ACK，在 `sent_pn` 被确认时调用 `drop_ack_ranges(ack_largest)`。 |
| **1.12b** | 已修复 | `src/quic/QuicConnection.cpp:3481-3512`<br>`src/quic/QuicCongestion.cpp:115-127, 167-171` | **单一 `reset_packet_number_` 跨三空间导致 `in_flight` 永久泄漏**：路径迁移时 `reset_packet_number_` 设为 `Application.next_packet_number`（如 50），但随后若 Handshake 空间尚未丢弃并发送了 PN=6，`on_packet_sent` 会加 `in_flight`，而确认/丢包/丢弃时因 `6 < 50` 跳过扣减，永久抬高 `in_flight` 直至堵死发送。<br>**修复**：将 `reset_packet_number` 下沉到每个 `QuicPacketNumberSpace` 独立维护。 |
| **1.12c** | 已修复 | `src/quic/QuicUdpEndpoint.cpp:1293-1324, 1769-1796` | **Stateless Reset 反射违反 RFC 9000 §10.3.3**：对处于 `Draining`/`Closing` 的连接再次收到重复的对端 Stateless Reset 时，`handle_peer_stateless_reset` 因 `!terminal_closing()` 为假而返回 `false`，导致 `process_datagram` 落入未识别短头分支并**回发 Stateless Reset**。<br>**修复**：匹配 token 且连接仍挂接即置 `matched = true`，仅用 `if (!terminal_closing())` 保护 `begin_draining()`。 |
| **1.12d** | 已修复 | `src/quic/QuicTransportParamsCodec.cpp:404-415` | **`version_information` 角色校验反转**：注释写明“客户端的 Available Versions 必须包含 Chosen Version”，但第 406/413 行误判 `owner == QuicTransportParamOwner::Server`（`owner` 是发送方角色），导致服务端解析客户端参数时**完全跳过校验**。<br>**修复**：改为 `owner == QuicTransportParamOwner::Client`（或双端均强制非空且包含 Chosen Version）。 |
| **1.12e** | 已修复 | `src/quic/QuicTlsSession.cpp:855-916` | **`finish_handshake()` 提前置 `result_taken_ = true`**：在 `take_engine_leftover`、`apply_peer_transport_params`、`on_early_data_accepted` 之前就设置了 `result_taken_ = true`。任一步骤失败后，`handshake_done()` 误返 `true`、`resumption_master_` 未擦除、`post_buf_` 未清空，后续 CRYPTO 误走后握手路径。<br>**修复**：将 `result_taken_ = true` 移至所有校验成功之后，失败路径清理 `resumption_master_`/`post_buf_` 并置 `handshake_failed_ = true`。 |
| **1.12f** | 已修复 | `src/quic/QuicConnection.cpp:1379-1380`<br>`src/quic/QuicLossRecovery.cpp:30` | **3×PTO 关闭定时器与 `GracefulClosing` PTO 漏算 `max_ack_delay`**：`arm_close_timer()` 在 `publish_state(Closing/Draining)` 之后调用，传给 `quic_pto()` 的 `state_ == Established` 恒为 `false`，导致 3×PTO 始终漏加 `max_ack_delay`；`QuicLossRecovery.cpp:30` 在 `GracefulClosing` 态同样漏加。<br>**修复**：改用 `handshake_confirmed()`（及 `crypto_.application_write_ready()`）。 |

---

## 二、成员变量生命周期、所有权与资源滞留优化

### 2.1 关闭/握手后瞬态对象与密钥未及时释放
1. **非 TLS 告警关闭时滞留 ~64–72 KiB 握手引擎与 `post_buf_`**（`include/fiber/quic/QuicTlsSession.h`、`src/quic/QuicTlsSession.cpp`、`src/quic/QuicConnection.cpp`） —— **[已落地，commit `f363d338`]**
   - 已新增 `QuicTlsSession::release_on_close() noexcept` 并在 `enter_closing()` / `enter_draining()` / `detach_from_endpoint()` 调用，非 TLS 关闭时立即释放 `handshake_` 引擎与按需分配的 `PostHandshakeState`（擦除 `resumption_master` 并清空 `post_buf`），同时保留 `initialized_`、元数据与告警诊断字段；后握手错误分支同样立即释放 `PostHandshakeState`。
2. **`QuicConnection::initial_token_`（最高 16 KiB）全生命周期不释放** —— **[已落地，commit `cac88222`]**
   - 已随握手瞬态迁入 `QuicHandshakeState::initial_token`，并在丢弃 Initial 空间、`enter_draining()` 及 `detach_from_endpoint()` 时立即清空释放。
3. **`enter_draining()` / `detach_from_endpoint()` 未释放瞬态握手状态与密钥** —— **[已落地，commit `cac88222`]**
   - 已移除 `QuicCryptoBlockPool` 并合并瞬态密钥与 Initial/Handshake 空间为非池化的 `std::unique_ptr<QuicHandshakeState> handshake_`；`enter_draining()` 释放 `handshake_` 与 `previous_read_key_`，`detach_from_endpoint()` 释放 `handshake_` 并 `app_crypto_.reset()`。
4. **`QuicUdpEndpoint::original_dcid_index` 握手完成后永不注销**（`src/quic/QuicUdpEndpoint.cpp:1190, 1725`）
   - 服务端建连时将客户端原始 DCID 注册进 `dcid_tree_`，但直到连接彻底关闭才注销，长期将端点路由索引表体积放大 **+25%~33%**。
   - **建议**：服务端在丢弃 Initial 密钥（首包认证 Handshake 或握手完成）时立即注销 `original_dcid_index`，`detach_from_endpoint()` 保留幂等兜底。
5. **`QuicUdpEndpoint::close()` 滞留对象池内存** —— **[已落地，commits `cac88222`, `27a1ab41`]**
   - `QuicCryptoBlockPool`（原最高 381 KiB）已彻底删除（`cac88222`）；`output_frame_pool_` 已改为 4 KiB 页对齐 31 帧 Slab 池（空 Slab 超 4 页即时释放），并在 `QuicUdpEndpoint::close()` 调用 `output_frame_pool_.trim_empty()` 释放空闲页（`27a1ab41`）。
6. **`discard_packet_number_space` 清理不彻底 & `generate_forced_ack` 错误路径泄漏帧** —— **[部分落地，commit `cac88222`]**
   - `discard_packet_number_space` 已补齐 `ack_frame.reset()`、`largest_acked_packet_number`/`largest_range`/`ack_range_count`/`pto_probe_time` 复位与 `initial_token` 清空，并跳过同包内已丢弃空间的尾部 ACK 记录；仅余 `generate_forced_ack` 在 `quic_prepare_ack_frame` 失败时的帧释放待补。
7. **1-RTT 前向安全与密钥擦除漏洞** —— **[已落地，commit `cac88222`]**
   - `QuicApplicationCrypto`（原 `QuicCryptoState`）已将 `read_secret_` 与 `next_read_secret_` 合并为单一槽位原地更新（-49 B/连接），移动构造/赋值已改用 `OPENSSL_cleanse`。

### 2.2 回调重入、流控与边缘生命周期缺陷 —— **[已全部修复，commit `acd884c5`]**
1. **`QuicUdpEndpoint::shutdown()` / `fail_io()` 同步回调重入导致迭代器失效或 UAF** —— **[已修复，commit `acd884c5`]**
   - `shutdown()` 已提前缓存 `next`；`fail_io()` 已改为在非 `terminal_closing()` 时记录 `InternalError` 后直通 `force_detach_connection()`；`detach_connection()` 增加 `!attached_to_endpoint()` 幂等守卫，`force_detach_connection()` 与 `enter_closed()` 在 `mark_closed()` 前持有局部 `QuicConnection::Lease` 防止 `on_state_change(Closed)` 重入引发 UAF。
2. **`QuicStreamTable::clear()` 析构回调窗口暴露悬空 `Bucket::stream`** —— **[已修复，commit `acd884c5`]**
   - 已改为先 `std::move(buckets_)`、`std::exchange(bucket_count_, 0)` 并清零 `size_`，再逐槽置空并执行 `detach_from_connection()` 与 `Lease::reset()`。
3. **`QuicStream::try_write(mem::IoBufChain &)` 在 `Invalid` 时静默丢弃调用方前缀数据** —— **[已修复，commit `acd884c5`]**
   - 已为 `QuicStreamSendQueue::try_append_chain` 增加 `max_bytes` 参数并前置完成校验与单遍转移切分，`QuicStream::try_write(mem::IoBufChain &)` 前置检查 `can_append()` 且移除 `take_prefix`，任意错误均不丢失调用方数据。
4. **连接级接收流控 `MAX_DATA` 按收包推进而非应用消费推进** —— **[已修复，commit `acd884c5`]**
   - 已拆分 `QuicConnection::recv_data_received_`（校验 `FLOW_CONTROL_ERROR`）与 `recv_data_consumed_`（由 `try_read`/`read`/`stop_read`/`close`/`recv_reset_stream_frame` 及已停收流迟到帧同步推进并按 `recv_data_consumed_ + conn_recv_limit` 触发 `MAX_DATA`）；`QuicStreamRecvQueue::should_extend_max_stream_data()` 已增加 `has_final_size_` 短路。
5. **非致命帧错误波及整包/合包状态** —— **[已修复，commit `acd884c5`]**
   - 已新增 `QuicConnection::recv_stream_data_blocked_frame()` 静默忽略已退役的本地/对端流并校验非法方向与未打开/越界流；`quic_process_datagram()` 中后续包非致命失败且 `has_good_packet && !conn.closing()` 时返回前序有效包的 `aggregate`。
6. **PMTUD 与路径状态清理漏洞** —— **[已修复，commit `acd884c5`]**
   - `QuicPath::mtu_packet_numbers` 已默认初始化为 `UINT64_MAX`（`kUnsetPacketNumber`）；`expire_mtu_discovery()` / `handle_mtu_ack()` 已清理残留未发 `Ping` 探测帧；`expire_mtu_delay()` 移除无效二分循环；`set_active()` 与同 IP 迁移校验同步更新 `congestion().mtu`；`free()` 释放非 `Idle` 路径后重设验证定时器；`on_validation_timer()` 在 `connection_.closing()` 后立即退出。
7. **构造期不变量与冗余可空指针** —— **[已修复，commits `1984080c`, `acd884c5`]**
   - `QuicUdpEndpoint::socket_` 已内联（`1984080c`）；`QuicHandshakeGate` / `QuicLocalStreamGate` 及其 `Waiter` 的 `connection_`/`gate_` 已改为非空引用成员，并已删除与 `options_` 重复的 `QuicConnection::destroy_owner_`/`on_destroy_`（`acd884c5`）。

---

## 三、CPU 热点性能优化

### 3.1 热路径巨额栈清零与冗余批发送轮次（单包最高节省 >50 KiB `memset`） —— **[已全部落地，commit `f2d3605c`]**
1. **QLog 关闭时每包仍清零 8,704 B 栈数组** —— **[已落地，commit `f2d3605c`]**
   - 已将 `QuicQlogFrameSummary` 改为 `union Payload`（136 B → 64 B，`static_assert` 锁定）；新增惰性借用 `thread_local` 暂存区的 RAII `QuicQlogFrameCollector` 替换 TX/RX 栈数组；`emit_packet_sent`/`emit_packet_received` 透传 `frames_truncated` 修复超过 64 帧漏标问题。
2. **`QuicSendScheduler::flush_connection` 与 `DatagramFd` 每批 ~30–50 KiB 栈清零** —— **[已落地，commit `f2d3605c`]**
   - `QuicSendScheduler` 已内联 `datagrams_`/`messages_` 并就地填充，移除热路径 `specs[64]`（仅 GSO 回退时原地覆写 `messages_.specs`），`messages_.count == 1` 直走 `socket_->try_send_packet()`；
   - `DatagramFd::try_recv_packets`/`try_send_packets` 已拆出 `count == 1` 快路径，批量路径改为未清零栈 `mmsghdr` + AoS 辅助槽按 `0..count-1` 写入并去掉循环前 `slots[i].result` 构造；`QuicUdpEndpoint::pump_receive()` 短批后改用单包 `try_recv_packet()` 探测 `EAGAIN`。
3. **每次 Paced / CWND 满批都多空跑一轮 `flush_connection()`** —— **[已落地，commit `f2d3605c`]**
   - 已在 `sent_count == datagram_count && !arena_limited && (pacing_delayed || terminal_status != Encoded)` 时直接 `remove(connection)`、按需武装 pacing 定时器并返回（保留 `arena_limited` 守卫防止 64 KiB 发送缓冲将满时误早退）。

---

### 3.2 Timer 二叉堆高频抖动（批内 64× / 每包 4× `cancel + post_at`） —— **[已全部落地，commits `ca735b9c`, `bd48fed0`]**
- **位置**：`include/fiber/quic/QuicConnection.h`、`src/quic/QuicConnection.cpp`、`include/fiber/quic/QuicPacketProcessor.h`、`src/quic/QuicPacketProcessor.cpp`、`include/fiber/quic/QuicUdpEndpoint.h`、`src/quic/QuicUdpEndpoint.cpp`、`src/quic/QuicSendScheduler.cpp`、`src/quic/QuicPathManager.cpp`
- **已落地实现**：
  1. `QuicPathManager::arm_validation_timer()` 已通过 `armed_expires_` 缓存实现去重（`ca735b9c`）。
  2. 将 `on_ack_eliciting_packet_sent()`、`arm_loss_detection_timer()` 与 QLog `maybe_emit_recovery_metrics()` 从 `commit_send_datagram()` 下沉到 `finish_send_batch()`（每批 1 次替代最多 64 次）。
  3. 将 `idle_timer_entry_`、`keepalive_timer_entry_`、`close_timer_entry_`、`key_update_discard_timer_entry_` 4 个低频连接定时器复用为单一 `lifecycle_timer_entry_`，配套 `idle_deadline_`/`keepalive_deadline_`/`close_deadline_`/`lifecycle_armed_deadline_` 实现**惰性截止时间更新**（正常收发包向后顺延 `idle_deadline_`/`keepalive_deadline_` 零堆操作，到期时自动按剩余时长重插；仅出现更早 deadline 如 `close_deadline_` 时更新堆）。
  4. 为 `loss_timer_entry_` 缓存 `(loss_timer_mode_, loss_armed_deadline_)` 去重，deadline 未变化时跳过堆操作；RX 新增 `QuicPacketProcessResult::processed_ack`，仅在 `processed_ack || handshake_confirmed || path_validated || has_handshake_state()` 时刷新 `arm_loss_detection_timer()`。

---

### 3.3 ACK 处理、发送队列与重组器算法退化（`O(BDP²)` / `O(N²)`） —— **[已全部落地，commits `27a1ab41`, `97291428`]**
1. **`QuicAckHandler::handle_ack_range` 反向遍历 `sent_frames` 导致 `O(BDP²)`/RTT**（`src/quic/QuicAckHandler.cpp`） —— **[已落地，commit `27a1ab41`]**
   - 已随 §4.2 切换至连续 64 B `QuicSentPacketRing`：顺序 ACK 走 O(1) 队首快路径，乱序/SACK 使用单调绝对游标 `cursor_abs` + `lower_bound_abs()`（O(1) 偏移直达与 O(log min(delta, N)) 上界二分），帧末统一 `maybe_shrink()`。
2. **`QuicStreamSendQueue::mark_acked` / `mark_failed` 无早停且重复扫描 `ready_head_`**（`src/quic/QuicStreamSendQueue.cpp`） —— **[已落地，commit `97291428`]**
   - `mark_acked` 已补齐 `length > 0` 守卫与 `if (cur->offset >= end) break;` 早停，并移除冗余 `ready_head_` 重算扫描；`mark_failed` 已改为单遍维护 `first_ready` O(1) 更新 `ready_head_`（`length == 0` 跳过链表扫描），`try_merge_with_next` 返回 `bool` 支持同时向后与 `prev` 合并及向前与 `next` 合并。
3. **`QuicDataReassembler::insert` 缺少顺序追加快路径与 `OutOfOrderOnly` 冗余遍历**（`src/quic/QuicDataReassembler.cpp`） —— **[已落地，commit `97291428`]**
   - 已新增 `tail_ == nullptr || offset >= tail_end` 顺序追加与 `data_end <= head_->offset` 首部前插的 O(1) 单洞快路径（跳过 `insert_cost` 与通用循环）；已移除 `OutOfOrderOnly` 下冗余的 `contiguous_end_after_insert()` 及二次 `insert_cost()` 扫描；通用路径通过 `locate(offset)` 一次性定位并缓存 `(prev, cur)` 复用于 `insert_cost`/`compact_missing`/主插入循环，并修复左合并失败时漏尝右合并及右合并吸收 `cur` 后游标推进；当活跃乱序 extent 达到 32 时按需构建基于 `IntrusiveRbTree` + 64 项 Slab 的 `OutOfOrderIndex`（队列排空或 OOM 时自动释放，保持 `sizeof(QuicDataReassembler) == 104 B` 与零 `IoBufNode` 膨胀）。

---

### 3.4 端点连接路由（RB-Tree → 随机种子哈希表）与抗 Hash-Flooding DoS —— **[已全部落地，commit `bd48fed0`]**
- **位置**：`include/fiber/quic/QuicConnectionId.h`、`src/quic/QuicConnectionId.cpp`、`include/fiber/quic/QuicUdpEndpoint.h`、`src/quic/QuicUdpEndpoint.cpp`
- **已落地实现**：
  - `init_internal()` 使用 `RAND_bytes` 生成每端点 128-bit 随机种子 `hash_seed_`（`release_routing_tables()` 退出时 `OPENSSL_cleanse` 擦除），统一驱动 `hash_dcid()`、`hash_stateless_reset_token()` 与 `hash_stateless_peer()`，消除无种子 FNV-1a 碰撞导致的链表退化与双 IP 限速绕过。
  - 删除 `DcidTree` 红黑树与内联 16 KiB `reset_token_buckets_[2048]`，改为基于 `IntrusiveListHook` 的动态侵入式哈希表：初始桶数按 `min(256, max_buckets)` 小步起步（零冷启动浪费），当 `count > bucket_count` 时翻倍重哈希直至由 `max_connections` 导出的上限（DCID 上限按 `max_connections * 4`，Reset Token 上限按 `max_connections * 8`，向上取 2 的幂）。
  - `QuicConnectionId` 移除 8 B `hash_` 降至 **21 B**，`from_bytes()` 内联并跳过尾部清零，`equals()` 8 字节走单条 `uint64_t` 比较；`QuicConnectionIdIndex`（48 B）与 `QuicStatelessResetTokenIndex`（32 B）改用双向 `IntrusiveListHook` + `container_of` 实现 O(1) 摘链；`handle_peer_stateless_reset()` 增加 `reset_token_count_ == 0` 快路径。

---

### 3.5 收发包堆分配、原子 CAS、结构体大拷贝、重复查找与协程开销 —— **[已全部落地，commit `d7da2807`]**
1. **`quic_decode_packet` 每包堆分配 `IoBuf` & 单 STREAM 帧双原子 CAS**（`src/quic/QuicPacketCodec.cpp`、`src/quic/QuicPacketProcessor.cpp`、`src/quic/QuicUdpEndpoint.cpp`） —— **[已落地，commit `d7da2807`]**
   - `quic_decode_packet` 已将明文 `IoBuf` 获取后移至去包头保护、PN 解码与密钥就绪校验之后，并将申请容量缩减为 `ciphertext_len - kAeadTagLength`；
   - `QuicUdpEndpoint` 已新增端点级可复用可追踪 `rx_plaintext_buf_`（`acquire_rx_plaintext_buf` / `return_rx_plaintext_buf`，上限 4 KiB，关闭与重置时回收），所有纯 ACK/控制/验签失败包零堆分配复用；`quic_process_initial_datagram` 改为 2 KiB 栈缓冲（超大包借用端点缓冲），零堆分配；
   - `process_decoded_packet` 已改用可变 `decoded_payload` 引用与 `take_or_retain_frame_data()`：包内最后一帧 `STREAM`/`CRYPTO`（`payload.empty()`）直接 `consume` + `uncommit` + `std::move` 移交所有权，彻底消除 2 次原子 CAS。
2. **每帧三重 `find_stream()` 查找 & 写入/切片多次多余原子 CAS & 未合并多段 STREAM**（`src/quic/QuicConnection.cpp`、`src/quic/QuicStreamTable.cpp`、`src/quic/QuicStreamSendQueue.cpp`、`src/quic/QuicStream.cpp`、`src/http/ClientHttp3Request.cpp`、`src/http/ServerHttp3Request.cpp`） —— **[已落地，commit `d7da2807`]**
   - `QuicConnection::recv_stream_frame()` 与 `recv_reset_stream_frame()` 已缓存单次 `find_stream()` 指针；`QuicStreamTable` 新增单遍 `prepare_insert_slot()` + `commit_insert_slot()`，`attach_stream()` 与 `insert()` 均收敛为 1 次线性探测；
   - `QuicStreamSendQueue::encode_stream_frame()` 切片时改用 `cur->buf.uncommit()` 零 CAS 就地截断，并合并编码连续同偏移 `Ready` 节点（同步修复 `ClientHttp3Request`/`ServerHttp3Request` 的 QLog `http:frame_parsed` 在单帧含 FIN 立即退役流后改为使用 `quic_lease_.get()`）；
   - 新增 `QuicStreamSendQueue::try_append(mem::IoBuf &&)`、`QuicStream::try_write(mem::IoBuf &&)` 与 `try_append_bytes()`：合并判断前置至 `pool_->alloc()` 之前并校验 `tail_->offset + readable == total_appended_bytes_`，连续小写（`const void *`）直接追加到独占 `Ready` 尾缓冲（非 FIN 按 `1024 - kIoBufControlBlockSize` 预留合并余量）。
3. **双层协程帧分配 & `await_ready()` 违背 `EventLoop::now()` 规范**（`include/fiber/quic/QuicStreamRecvQueue.h`、`src/quic/QuicStreamRecvQueue.cpp`、`src/quic/QuicStream.cpp`、`src/quic/QuicHandshakeGate.cpp`） —— **[已落地，commit `d7da2807`]**
   - `QuicStream::read()` 已改为单协程循环直接 `co_await QuicStreamRecvQueue::ReadAwaiter`，消除双层协程帧堆分配；
   - `WriteAwaiter::await_ready()`、`ReadAwaiter::await_ready()` 与 `QuicHandshakeGate::Waiter::await_ready()` 已改为仅在 `has_timer()` 为真时使用 `EventLoop::current_or_null()->now()`，消除无条件 `steady_clock::now()` 系统调用与时钟源混用。
4. **`QuicPacketHeader` / `QuicInputFrame` 值拷贝、1-RTT TX 双缓冲与 Varint 编解码**（`include/fiber/quic/QuicCursor.h`、`include/fiber/quic/QuicFrame.h`、`include/fiber/quic/QuicConnectionId.h`、`src/quic/QuicTransportCodec.h/.cpp`、`src/quic/QuicPacketCodec.h/.cpp`、`src/quic/QuicPacketProcessor.cpp`、`src/quic/QuicUdpEndpoint.cpp`） —— **[已落地，commit `d7da2807`]**
   - 新增引用出参 `quic_parse_packet_header(..., QuicPacketHeader &)`、`quic_decode_packet(..., QuicPacketHeader &, ...)`、`quic_process_datagram(..., QuicPacketHeader &, ...)`、`quic_parse_frame_for_receiver(..., QuicInputFrame &)` 及 `QuicInputFrame(NoInit)`，消除 RX 路径 `QuicPacketHeader` 多次值拷贝与每帧 64 B union 清零；
   - 新增 `quic_seal_prepared_packet()` 复用于 `build_send_datagram()` 与 `build_path_control_datagram()`，消除 TX 重复构造 `QuicPacketHeader` 与重复 `payload_capacity` 计算，并对 1-RTT 短头直接向 `datagram.data + short_header_len` 编码并原地 `EVP_AEAD_CTX_seal`，免去 `send_plaintext_buffer_` 双缓冲；
   - `quic_varint_len`/`quic_parse_varint`/`quic_write_varint`/`quic_skip_varint` 已内联至 `QuicTransportCodec.h`（1 字节快路径 + 2/4/8 字节 `memcpy` + `__builtin_bswap`），帧类型改为表驱动 1 字节快路径，ACK 区间首遍仅按前缀位跳长度，`quic_create_output_frame` 拆分为独立的 `measure_output_frame` 与 `write_output_frame` 消除重复 `quic_varint_len` 计算。
5. **其余热路径冗余操作**（`include/fiber/quic/QuicLocalStreamGate.h`、`src/quic/QuicLocalStreamGate.cpp`、`src/quic/QuicPathManager.cpp`、`src/quic/QuicPacketProcessor.cpp`、`src/quic/QuicSendScheduler.cpp`） —— **[已落地，commit `d7da2807`]**
   - `QuicLocalStreamGate::on_capacity_change()` / `on_state_change()` 已内联 `if (has_waiters())` 守卫；
   - `QuicPathManager::find()` 已优先命中 `active_`，并复用 `IpAddress::operator==` 移除 `QuicPathManager` 与 `QuicPacketProcessor` 中的重复 `ip_address_equal()`；
   - `QuicPacketProcessor.cpp` 已用 `if (conn.has_handshake_state())` 门控服务端 1-RTT 包对 `discard_encryption_level(EarlyData)` 与 `maybe_release_handshake_state()` 的调用；
   - `QuicSendScheduler::flush_connection()` 在 `sendmmsg` 部分发送后改为循环直接重试发送已加密尾部 `&messages_.specs[msg_offset]`（含尾部 GSO 回退），仅在遇错时回滚未发数据报并立即返回错误。

---

### 3.6 Pacer、CUBIC 拥塞控制与 Loss Recovery 算法/数值优化 —— **[已全部落地，commit `b396c785`]**
1. **`QuicPacer` x87 `long double`、除法防溢出与批内 32× 重复计算**（`include/fiber/quic/QuicPacer.h`、`src/quic/QuicPacer.cpp`、`src/quic/QuicSendScheduler.cpp`） —— **[已落地，commit `b396c785`]**
   - `pacing_rate()`、`refill_budget()` 与等待时间计算已全部切换至 `unsigned __int128`（消除 x87 `long double` 与 7 次拆段除法，含满额早退与 64 位定长除数快路径），`saturating_mul()` 改为 `__builtin_mul_overflow`；
   - 新增 `quic_pacer_prepare_batch()` / `quic_pacer_batch_ready()` / `quic_pacer_batch_decision()`，`QuicSendScheduler::flush_connection()` 每批仅算一次速率/容量与补给，逐包仅内联比较 `budget_bytes >= mtu`，仅在因 pacing 退出时计算 deadline。
2. **`QuicCongestion` 数值截断/过冲缺陷与每包冗余计算**（`include/fiber/quic/QuicCongestion.h`、`src/quic/QuicCongestion.cpp`、`src/quic/QuicAckHandler.cpp`、`tests/quic_kat/gen_cubic_kat.py`、`tests/QuicCubicVectors.h`） —— **[已落地，commit `b396c785`]**
   - `handle_ack_range()` 已改为仅在 `now < cg.recovery_start` 时惰性调用 `quic_oldest_sent_time()`；
   - 新增 `QuicCubicAckCache`（按 `mtu` 校验失效）在单 ACK 帧内缓存 `w_cubic`，并将 `cubic_cc()` 简化为单次除法；
   - `QuicCongestionState` 在尾部 padding 零开销新增 Q32 定点余数 `w_est_frac`，消除大窗口下 `w_est` 整除归零冻结；
   - `quic_congestion_cubic_time()` 改用 `unsigned __int128` 与 `1 << ((bit_width(v) + 2) / 3)` 单调收敛整数立方根（64 位快路径 + 128 位兜底），消除高 BDP 过冲与有符号溢出，同步重生成 KAT 向量（10 GiB 扫描最大误差 `1.002 ms`）；
   - `QuicRttState` 新增 `avg_rtt_rem_us` / `rttvar_rem_us`，`quic_rtt_sample()` 在微秒域执行方向感知舍入 EWMA 并保留 `ack_delay` 微秒精度，消除 8 ms 桶冻结与 `rttvar` 无法衰减至 3 ms 以下的缺陷。
3. **`QuicLossRecovery` 循环内陈旧阈值与 `pto_backoff` 有符号溢出 UB**（`src/quic/QuicLossRecovery.cpp`） —— **[已落地，commit `b396c785`]**
   - `quic_detect_lost()` 在循环内按当前 `front->packet_number` 更新 `packet_threshold` 并采用防溢出时间比较；
   - `pto_backoff()` 改用 O(1) 位移并将上限封顶为 24 小时（`kMaxPtoBackoff`），新增防溢出 `compute_remaining_wait()` 消除 `anchor + INT64_MAX` 回卷导致的 0 延迟 PTO 自旋；
   - `quic_loss_detection_timer()` 已将 `loss_threshold` 提取到循环外，并在 `has_lost` 为真时跳过后续空间 PTO 及 `client_handshake_quiescent` 计算；在 `quic_loss_detection_timer()` 与 `quic_queue_pto_probe_frames()` 中按 RFC 9002 §6.2.1 门控握手确认前的 Application 空间 PTO。

---

### 3.7 加解密上下文复用、抗 Initial 洪水、UDP 收发缓存冲突与 QLog 性能 —— **[已全部落地，commit `27e30626`]**
1. **未缓存的静态密钥 `EVP_AEAD_CTX` / `HMAC_CTX` 与多余 SHA-1**（`include/fiber/quic/QuicToken.h`、`src/quic/QuicToken.cpp`、`src/quic/QuicCrypto.h/.cpp`、`include/fiber/quic/QuicUdpEndpoint.h`、`src/quic/QuicUdpEndpoint.cpp`） —— **[已落地，commit `27e30626`]**
   - 新增可复用 `QuicAddressTokenCodec` 并在 `QuicUdpEndpoint` 预初始化 `address_validation_key` 的 AES-256-GCM `EVP_AEAD_CTX`；Token 明文改直接编码原始 IPv4/IPv6（及 Retry 端口）并去掉 SHA-1（IPv4 NewToken 缩减 15 B）；
   - `QuicUdpEndpoint` 预计算 `stateless_reset_secret` 的 keyed `SHA256_CTX`（`ipad`/`opad`），`create_stateless_reset_token()` 零堆分配直接复用，并在 `reset_init_state()` / `close()` / 析构中 `OPENSSL_cleanse`；
   - `quic_create_retry_integrity_tag()` 对 v1/v2 RFC 常量 `retry_key` 全局静态缓存只读 `EVP_AEAD_CTX`，并移除 1.5 KiB `pseudo_packet` 栈零初始化。
2. **未认证 Initial 包先建连后验签（默认 `retry = false` 下的 DoS 放大）**（`src/quic/QuicCrypto.h/.cpp`、`src/quic/QuicTransportCodec.h/.cpp`、`include/fiber/quic/QuicConnection.h`、`src/quic/QuicConnection.cpp`、`include/fiber/quic/QuicPacketProcessor.h`、`src/quic/QuicPacketProcessor.cpp`、`src/quic/QuicUdpEndpoint.cpp`） —— **[已落地，commit `27e30626`]**
   - 新增单向 `quic_derive_initial_key_slot()` / `quic_derive_initial_key_from_secret()` 与可移动 `QuicProtectionKeySlot`；服务端在调用 `create_connection()` 前先于栈上仅派生客户端读 Initial 密钥，借 `send_plaintext_buffer_` 完成去包头保护、AEAD 验签与全帧语法预检，伪造/畸形 Initial 零分配直接丢弃；通过后再建连并经 `install_preverified_initial_crypto()` 移交读密钥（复用 `initial_secret` 仅派生服务端写密钥）及 `QuicPreDecodedInitial`；
   - `encode_invalid_token_close_packet()` 直接向栈缓冲编码 `CONNECTION_CLOSE` 帧并仅派生服务端写密钥，消除 `IoBuf` 堆分配。
3. **`read_buffer_` 64 KiB 2^N 步长导致 L1d 组冲突 + 缺少 `UDP_GRO`**（`CMakeLists.txt`、`cmake/CompilerChecks.cmake`、`include/fiber/net/UdpPacket.h`、`include/fiber/net/UdpSocket.h`、`include/fiber/net/detail/DatagramFd.h`、`src/net/UdpSocket.cpp`、`src/net/detail/DatagramFd.cpp`、`include/fiber/quic/QuicUdpEndpoint.h`、`src/quic/QuicUdpEndpoint.cpp`） —— **[已落地，commit `27e30626`]**
   - 接收槽步长按奇数倍 64 B 对齐（64 KiB 槽步长 65,600 B）打破 L1d/L2 2^N 组冲突，并在 `EndpointOptions` 新增可配置 `recv_buffer_slot_size` 与 `enable_udp_gro`；
   - 新增 `FIBER_ENABLE_UDP_GRO` / `FIBER_HAVE_UDP_GRO` 检测、`UdpBindOptions::recv_gro`、`UdpSocket::set_recv_gro()`、`UdpPacketRecvResult::gro_segment_size` 与 `SOL_UDP`/`UDP_GRO` cmsg 解析；`QuicUdpEndpoint` 在 64 KiB 槽位下自动启用 `UDP_GRO` 并在 `pump_receive()` 与 `recv_once()` 中按预算安全切分聚合包。
4. **QLog 开启期的阻塞 I/O、虚调用与跨核锁争用**（`include/fiber/quic/QuicQlog.h`、`src/quic/QuicQlog.cpp`、`include/fiber/quic/QuicQlogFileSink.h`、`src/quic/QuicQlogFileSink.cpp`） —— **[已落地，commit `27e30626`]**
   - `QuicQlogDirectoryFactory::Options::async_writer` 默认改为 `true`，新增 `QuicQlogAsyncWriter::Stream` + `submit_open()` 将 `::open()` 下沉至后台写线程，文件名附带单调序号（`<odcid>_<seq>_<role>.sqlog`）防 ODCID 碰撞覆盖；
   - 引入 32 B `OpNode`（含空闲池）处理 `OpenStream`/`CloseStream`/`CloseFd` 哨兵，`Chunk` 嵌入 `OpNode` 精准对齐 16,384 B 且跳过数据区零初始化；`QuicQlogSinkOps` 新增 `close_and_destroy` 合并 `flush+close`；新增单锁 `submit_and_acquire_chunk()` 与同目标连续块 `writev()` 批写；
   - `QuicQlogTrace` 移除 `FixedRecordSink` 与 `json::Generator` 虚调用，改用借用 `thread_local` 8 KiB 缓冲的内联 `QlogJsonWriter`（整数定点相对时间 + 整数 RTT + 常量键直拷 + 调用方字符串转义），对象压至 ≤256 B；将 `kQuicQlogFramesTailReserve` 提升至 320 B 修复最坏 `AckEcn`（286 B）事件丢弃；采样计数改每线程缓存并 `alignas(64)` 隔离只读配置与原子计数。

---

## 四、内存占用与结构体布局优化

### 4.1 `QuicConnection` 内存瘦身（9,776 B → 7,520 B → 7,016 B → 已降至 5,976 B） —— **[已全部落地，commits `cac88222`, `27a1ab41`, `f363d338`, `bd48fed0`]**
在 10 万并发连接下，`QuicConnection` 本体常驻内存由最初 **~932 MiB** 压降至 **~570 MiB**（QLOG=0；不含应用对象与流）。通过生命周期分层（分离握手瞬态与稳态）、字段/索引压缩、低频定时器复用与 `next_read_key_` 惰性化，单连接本体累计压降 **3,800 B（-38.9%）**（含握手状态外置后总常驻压降 **~4,584 B**）：

| 优化项 | 落地后占用 | 实现方案与状态 | 单连接节省 |
| --- | ---: | --- | ---: |
| Initial + Handshake `QuicPacketNumberSpace` + 握手期字段 | 8 B 指针 | **[已落地，commit `cac88222`]** 与 `QuicHandshakeCrypto` 合并迁入非池化的 `std::unique_ptr<QuicHandshakeState>`，握手确认且瞬态密钥清空后直接 `delete`（`QuicConnection` 降至 **7,704 B**） | **~2,856 B（已兑现）** |
| `QuicApplicationCrypto` 预派生 `next_read_key` + 冗余 `read_secret` | 8 B 指针 | **[已全部落地]** 合并 `read_secret`/`next_read_secret`（-49 B，`cac88222`）；`next_read_key_` 改为 `std::unique_ptr<QuicPacketProtectionKeys>`（-584 B），拆分 `quic_advance_next_read_secret()`（握手/切换后原地推进 secret 保证 RFC 9001 §6.5 前向安全、零分配）与 `quic_ensure_next_read_key()`（仅在 `handshake_confirmed` 且收到翻转 `key_phase` 时惰性派生并按代缓存防伪造 DoS；本地 TX 主动切换在栈上派生零堆分配） | **633 B（已兑现）** |
| `QuicConnection::options_` 重复与剩余握手字段 | 0 B 冗余 | **[已落地，commit `f363d338`]** 拆解 `Options options_`，删除与 `active_path()` 重复的 `local_addr`/`remote_addr`/`remote_connection_id`、推导 `initial_destination_connection_id`、将 `retry_source_connection_id` 迁入 `QuicHandshakeState`，移除 `recv_flow` 重复上限与仅构造期使用的 `max_peer_*_streams`/`initial_path_validated`，收窄版本列表长度为 `uint8_t` | **~200+ B（已兑现）** |
| `QuicPathManager` 内联 3 路径 + `QuicPath` 内部膨胀 | 664 B | **[已落地，commit `f363d338` + CID 瘦身（保持 3 路径全内联）]** `QuicPath` 窄化 `mtu`/`mtud`/`max_mtu` 为 `uint16_t`、`tries` 为 `uint8_t`、合并 `challenge[2][8]`→`[8]`、删除死字段 `mtu_unvalidated`/`used`、零 padding 重排并随 `QuicConnectionId` 瘦身降至 **192 B**（248 B→192 B）；按零堆分配策略保持 3 条路径全部内联 | **168 B（已兑现）** |
| `QuicConnectionId` + `QuicConnectionIdIndex`(4×) + `QuicStatelessResetTokenIndex`(8×) | 紧凑侵入式 | **[已落地，与 §3.4 联动]** `QuicConnectionId` 去 `hash_` 降至 21 B；`QuicConnectionIdIndex` RBTreeHook→`IntrusiveListHook` 降至 48 B；`QuicStatelessResetTokenIndex` 改 `IntrusiveListHook` + `container_of` 降至 32 B（`QuicRemoteConnectionIdSlot` 80 B） | **~304 B（已兑现）** |
| 8 个 `EventLoop::TimerEntry`（含 `QuicPathManager`） | 280 B（5 个） | **[已落地，与 §3.2 联动]** 将 `idle`/`keepalive`/`close`/`key_update_discard` 4 个低频连接级定时器合并为单一 `lifecycle_timer_entry_` + 惰性截止时间（净省 3×56 B - 40 B） | **128 B（已兑现）** |
| `QuicTlsSession` 服务端死字段 | 104 B | **[已落地，commit `f363d338`]** 将 `resumption_master_`(56 B) + `post_buf_`(48 B) 迁入按需分配的 `PostHandshakeState*`（服务端稳态零分配）；`engine_` 由 `std::variant` 改为静态分派 `HandshakeBase*`（-8 B） | **112 B（已兑现）** |
| `QuicDataReassembler` 布局与字段收窄（Application 空间） | 88 B | **[已落地，commit `f363d338`]** `max_active_extents_`/`active_extent_count_`/`compact_min_backing_capacity_` 改 `uint32_t` 并重排对齐（104 B→88 B，保留 `buffer_limit_`/`buffered_bytes_` 为 `size_t`；同步为 `QuicStream` 与 `QuicHandshakeState` 受益） | **16 B（已兑现）** |
| `QuicConnection` 零散 `bool`/小枚举字段重排 | 已紧凑 | **[已落地，commit `f363d338`]** 将交错排列的 `uint32_t`/`IoErr`/`uint8_t`/`bool` 集中紧凑排列至尾部 | **~32–40 B（已兑现）** |
| **合计（稳态服务端连接）** | **5,976 B（QLOG=0；QLOG=1 为 5,984 B）** | **握手外置（`cac88222`）+ 4.2 空间瘦身（`27a1ab41`）+ 4.1 布局/解耦（`f363d338`，-504 B）+ 4.1/3.2/3.4 索引、定时器与惰性 `next_read_key_`（`bd48fed0`，-1,040 B）** | **累计实测压降 3,800 B（本体 -38.9%）** |

---

### 4.2 在途包跟踪瘦身：`QuicSentPacket` 紧凑环缓冲替代 176 B `QuicOutputFrame` —— **[已落地，commit `27a1ab41`]**
- **位置**：`include/fiber/quic/QuicSentPacket.h`、`src/quic/QuicSentPacket.cpp`、`include/fiber/quic/QuicFrame.h`、`src/quic/QuicFrame.cpp`、`include/fiber/quic/QuicPacketNumberSpace.h`、`src/quic/QuicPacketNumberSpace.cpp`、`include/fiber/quic/QuicSendScheduler.h`、`src/quic/QuicSendScheduler.cpp`、`src/quic/QuicUdpEndpoint.cpp`、`src/quic/QuicAckHandler.cpp`、`src/quic/QuicLossRecovery.cpp`、`src/quic/QuicConnection.cpp`、`src/quic/QuicPacketProcessor.cpp`
- **已落地实现**：
  - 引入 **64 B `QuicSentPacket`**（`static_assert(sizeof == 64)`，trivially copyable）与 64 B 缓存行对齐的 2^N 连续环缓冲 **`QuicSentPacketRing`**（32 B 内联），内联包级元数据、顺带 `ack_largest` 与第 1 个 `STREAM` 范围；罕见可重传控制/握手帧及同包第 2+ 个 `STREAM` 经由 8 B 无锚点环形侧表 **`QuicSidecarFrameList`** 挂载（支持搬移与零 OOM 重传）。
  - 环缓冲支持惰性分配、tombstone 单调二分、首尾实时裁切、空洞原地压缩、滞回自动缩容，以及发包前 `reserve_additional()` 预留 + `commit` 零分配 `push_back_reserved()`。
  - 删除 `QuicPacketNumberSpace::sending_frames` / `sent_frames` / `sent_acks[16]`：发包批暂存收敛至 `QuicSendPacketRecord`（含 `ack_staged_per_space` 防跨包重复暂存 `ack_frame`），纯 ACK 单独记入 8 槽 `pure_sent_acks` 防止单向收流撑爆环缓冲（`QuicPacketNumberSpace` 1,296 B → 1,120 B）。
  - `QuicFrameType` 收窄为 `uint8_t`、`QuicOutputFrame` 剥离在途包字段并打包标志位压至 **128 B**（`static_assert(sizeof == 128)`）、`reset()` 跳过 56 B union 清零；`QuicOutputFramePool` 重构为 **4 KiB 页对齐 31 帧 Slab 分配器**（空 Slab 自动回收 + `close()` 调 `trim_empty()`）。
  - 同步在 `reset_after_retry()` 修复 0-RTT `STREAM` 未调 `on_stream_send_failed()` 导致发送队列滞留 `Inflight` 的隐患，并在 `tests/QuicSentPacketRingTest.cpp` 覆盖 10,000 包高 BDP SACK/丢包/缩容、纯 ACK 洪流、顺带 ACK 丢包与多 `STREAM` + 侧表全流程。

---

### 4.3 `QuicStream` / `QuicStreamTable` / `QuicUdpEndpoint` / `QuicQlog` 内存优化 —— **[已全部落地]**
1. **`QuicStream`（368 B → 360 B → 320 B，QLOG=0/1 均为 320 B）** —— **[已落地]**：
   - `QuicDataReassembler` 88 B（104 B → 88 B）；
   - `QuicStreamRecvQueue`（160 B → **144 B**）：将 `low_water_` 置于 `reassembler_` 之前消除 `NonCopyable`/`NonMovable` 空基类在偏移 0 的 8 B ABI 碰撞填充，并将 `read_waiter_` 上移至 `stop_terminal_` 之前消除 8 B padding；
   - `QuicStreamSendQueue`（96 B → **80 B**）：删除与 `total_appended_bytes_` 恒等的冗余 `final_size_`（`final_size()` 返回 `has_final_size() ? total_appended_bytes_ : 0`），并将 `active_extent_count_` 收窄为 `uint32_t` 与 4 个 `bool` 紧凑对齐为零 padding；
   - `QuicStream`（360 B → **320 B**）：将仅 QLog 使用的 `recv_state_` 改名 `qlog_recv_state_` 并放入 `#if FIBER_ENABLE_QLOG`（非 QLog 构建 `sync_recv_state_from_queue()` 退化为空内联函数），将 `ref_count_`/`terminal_error_`/flags/QLog 状态集中紧凑排至尾部，QLOG=0 与 QLOG=1 均精准为 320 B。
2. **`QuicStreamTable` 滞回缩容与单遍早退遍历**（`include/fiber/quic/QuicStreamTable.h`、`src/quic/QuicStreamTable.cpp`、`src/quic/QuicConnection.cpp`） —— **[已落地]**：
   - `erase_at()` 已补齐 `maybe_shrink()` 滞回缩容（`bucket_count_ > 8 && size_ * 8 <= bucket_count_` 时持续折半至合适 2^N，最小 8 桶，OOM 时静默保留原表）；
   - `for_each()` 已按 `remaining = size_` 提前结束并支持返回 `bool` 提前退出；
   - 新增单遍零分配 `erase_if(pred, on_erased)`（从空桶后一槽起始扫描避免线性探测回绕重复访问，并在末尾统一触发一次 `maybe_shrink()`），`QuicConnection::on_early_data_rejected()` 已切换至单遍 `erase_if`，消除 `O(K × bucket_count_)` 退化。
3. **`QuicUdpEndpoint`（46,968 B → 38,752 B）与 `QuicPacketHeader` / `QuicClientCacheKey` 布局紧凑化** —— **[已落地]**：
   - `QuicStatelessPeerBucket` 用非零映射 `epoch`（`0` 作空槽哨兵，经 `epoch_count ^ (1ULL << 63)` 避开 0 秒冲突）去掉 `bool occupied` 降至 **24 B**（`static_assert` 锁定）；`QuicStatelessRateState` 同步移除 `global_initialized` 降至 **6,168 B**，改为 `std::unique_ptr<QuicStatelessRateState>` 仅在服务端 `init_internal()` 按需分配并在 `close()`/`reset_init_state()` 释放（客户端零分配，`QuicUdpEndpoint` 本体压降 **-8,216 B** 至 **38,752 B**）；
   - `QuicPacketHeader` 重排字段至零 padding **144 B**（176 B → 152 B → **144 B**）；`QuicClientCacheKey` 重排为相邻 `remote_addr` + `version` 降至零 padding **80 B**（88 B → **80 B**）。
4. **`QuicQlogTrace` 与 `QuicQlogAsyncWriter` 内存优化** —— **[已全部落地]**
   - `QuicQlogTrace` 压至 ≤256 B、`Chunk` 精准对齐 16,384 B（`27e30626`）；
   - `QuicQlogAsyncWriter` 已将活跃暂存配额（`staged_chunks_` / `max_staging_chunks_`）与排队写盘配额（`queued_chunks_` / `max_queued_chunks_`）彻底解耦（`QuicQlogDirectoryFactory` 自动将 `max_staging_chunks` 设为 `max_active_traces`，避免多活跃连接暂存缓冲饿死写盘队列），移除死字段 `Chunk::ephemeral`，并在 `submit_*` 与 `writer_loop()` 回收路径通过 `max_cached_chunks_`（默认 64 块 / 1 MiB）严格限制 `free_head_` 峰值后滞留上限（超限块在锁外释放）。

---

## 五、分阶段落地建议（Roadmap）

| 阶段 | 目标 | 推荐落地项 | 预期收益 |
| --- | --- | --- | --- |
| **Phase 1：止血修复（P0）**<br>**[已完成，`469e82b6..ba964509`]** | 消除内存安全、并发竞态、死锁与协议违例 | 1.1（ACK 间隙分裂越界+错序）、1.2（`mark_failed` UAF）、1.3（`MAX_STREAM_DATA` 复活流）、1.4（流退役漏调与 0 字节 EOF）、1.5（`detach` 孤立协程与 `WriteAwaiter` 摘链）、1.6（`start()` 读死锁）、1.7（`build_send_datagram` 漏回滚）、1.8（QLog 并发 `close(fd)` 与 chunk 泄漏）、1.9（路径定时器饿死）、1.10（包内路径失效与迁移 CID 退役）、1.11（`noexcept` 抛异常与 bind 失败泄漏）、1.12a–f（`drop_ack_ranges` 激活、分空间 `reset_packet_number`、Stateless Reset 反射、`version_information`、`finish_handshake`、3×PTO） | 彻底消除已知内存越界/UAF/死锁/流控泄漏风险 |
| **Phase 2：高性价比 CPU 速赢（P1）** | 最小改动获得最大吞吐与尾延迟提升 | 去掉 `qlog_frames[64]` 8.5 KiB 栈清零、`flush_connection` 与 `DatagramFd` 栈清零消除 + 去掉空转第二轮 + 单包走 `try_send_packet`（已全部落地，`f2d3605c`）；`handle_ack_range` O(1)/O(log N) 查找（已随 §4.2 落地，`27a1ab41`）；Timer 批内合并 + `idle`/`keepalive` 惰性时间戳 + `loss`/`validation` 去重（已全部落地）；`mark_acked` 早停（已随 §3.3 落地，`97291428`）；`recv_stream_frame` 消除三重哈希查找、`encode_stream_frame` 改 `uncommit` 零 CAS + 多段合并、单 STREAM 帧 RX 移动零 CAS、内联 Varint 编解码与单协程读（已全部随 §3.5 落地，`d7da2807`）；`QuicPacer` `__uint128_t`/批内 pacing、`QuicCongestion` 数值修复与 `QuicLossRecovery` PTO 封顶/门控（已全部随 §3.6 落地，`b396c785`）；关闭/断开立即释放 `tls_.engine_`（`f363d338`）与 `initial_token`/`handshake_`（`cac88222`），仅余 `original_dcid_index` 握手后注销待续 | 显著降低每包 CPU 周期、L1d 抖动与高并发尾延迟 |
| **Phase 3：架构级性能与内存瘦身（P2）**<br>**[已全部落地]** | 支撑高并发、高 BDP 与抗 DoS 生产部署 | 引入 64 B `QuicSentPacket` 连续环缓冲 + 128 B `QuicOutputFrame` Slab 池替代 176 B 在途节点（已落地，`27a1ab41`）；RX 复用可追踪 `IoBuf` + 1-RTT 原地加密（已随 §3.5 落地，`d7da2807`）；Initial 预验签后再建连、缓存 Token/Retry/HMAC 密钥上下文、`UDP_GRO` 支持与 `read_buffer_` 步长错位、QLog 异步 `::open()`/直写 JSON/`QuicQlogTrace` 缩至 ≤256 B 与 16,384 B `Chunk` 对齐（已全部随 §3.7 落地，`27e30626`）；`dcid_tree_` 改随机种子侵入式哈希表 + `reset_token` 双向链表动态桶（已随 §3.4 落地）；`QuicConnection` 4.1 全部瘦身（已全部落地，9,776 B → **5,976 B**）；`QuicStream` 320 B、`QuicStreamTable` 滞回缩容与单遍 `erase_if`、`QuicUdpEndpoint` 38,752 B（`stateless_rate_` 仅服务端分配）、`QuicPacketHeader` 144 B / `QuicClientCacheKey` 80 B 与 `QuicQlogAsyncWriter` 配额解耦和缓存上限已全部落地（§4.3） | 连接常驻内存降 ~39%，流常驻降 13%，大 BDP ACK 降为 O(1)/O(log N)，显著提升抗洪水与吞吐上限 |
