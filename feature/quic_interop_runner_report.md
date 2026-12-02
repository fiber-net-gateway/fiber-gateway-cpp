# QUIC 互操作报告（quic-interop-runner, Phase 1 + Phase 2）

日期：2026-12-02 ~ 12-03 · 分支：`feat/quic-interop-runner` · 运行器：官方 [quic-interop-runner](https://github.com/marten-seemann/quic-interop-runner)（`temp/quic-interop-runner`，compose v5.8.1，ns-3 仿真网络）

## 0. 概述

- **端点形态**：`tests/interop/InteropServer.cpp` / `InteropClient.cpp` 两个二进制（`FIBER_BUILD_QUIC_INTEROP`，默认 OFF），仅依赖公共 `<fiber/...>` 头；镜像 `fiber-quic-interop:latest`（`tests/interop/Dockerfile`，两阶段：Ubuntu 24.04 工具链构建 + 官方 QNS endpoint 基镜像），入口 `tests/interop/run_endpoint.sh`。
- **Phase 1 / 2 提交**：`490aa0a4`（端点二进制与镜像）、`a37f024c`（主动 key update API）、`d61561bd`（客户端 TLS 套件偏好）、`9bcf10e2`（keyupdate/chacha20/v2 测试场景接线），以及本批 Phase 2 收口提交（见 git log）。
- **自测矩阵**（fiber×fiber，全 10 个已接线场景）：**10/10 PASS**（H, DC, S, R, Z, 3, E, V2, U, C20）
- **对抗矩阵**（§2）：服务端 4 实现 × 21 场景、客户端 5 实现 × 19 场景，全部非 PASS 项已逐项归因（§3）。
- **Phase 2 修复面**：路径验证三层（拥塞豁免 / challenge 同值 / CID 长度）、反死锁握手 PTO + CRYPTO 作 probe、version_information 上限、验证定时器终态语义、互操作端点流 Lease 钉住与窗口化扇出；quiche 客户端 M 判定为对端缺陷关卷（§3.12）。
- **沉淀**：每个协议修复都落成了确定性单元测试（§4），无一依赖网络时序。

矩阵命令（在 `temp/quic-interop-runner` 下）：

```bash
.venv/bin/python3 run.py -s fiber -c fiber -t handshake,transfer,retry,resumption,zerortt,http3,ecn,v2,keyupdate,chacha20
.venv/bin/python3 run.py -s fiber -c ngtcp2,picoquic,quiche,quic-go -t <21场景> -j temp/interop-server.json -m -f
.venv/bin/python3 run.py -c fiber -s ngtcp2,picoquic,quiche,quic-go,nginx -t <19场景> -j temp/interop-client.json -m -f
```

## 1. 端点能力清单

| 场景 | Server | Client | 说明 |
|------|--------|--------|------|
| handshake / transfer / retry / resumption / zerortt / http3 / ecn / v2 / chacha20 / keyupdate | ✅ | ✅ | run_endpoint.sh `SUPPORTED_TESTS` |
| longrtt / multiplexing / amplificationlimit / transferloss / transfercorruption / blackhole / ipv6 / rebind-port / rebind-addr | ✅ | ✅ | 纯网络侧行为（ns-3 注入），端点无需特判 |
| handshakeloss / handshakecorruption | 127 | 127 | QIR 映射到 multiconnect 子测试，端点未声明（§3.9，Phase 3 接线） |
| goodput / crosstraffic | ✅ | ✅ | 测量型场景，本报告不展开 |
| connectionmigration | ❌ | ❌ | Phase 3：需 `preferred_address` + 客户端主动迁移 |

## 2. 矩阵结果

### 2.1 fiber 作 Server（客户端：quiche / picoquic / ngtcp2 / quic-go）

矩阵快照 `logs_2026-12-02T20:38:47`（已含 §3.5(a) 拥塞豁免——challenge 能上路但被 (b)/(c) 挡在判定外）；picoquic / quic-go 两行的 BP/BA 为 §3.5(b)/(c) 修复后复跑结果（`logs_fix_picoquic` / `logs_fix_quicgo`，2026-12-03）。

| client ↓ · server = fiber | H | DC | LR | M | S | R | Z | 3 | V2 | C20 | U | E | A | L1 | L2 | C1 | C2 | B | 6 | BP | BA |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| quiche | ✅ | ✅ | ✅ | ❌ | ✅ | ✅ | ✅ | ✅ | — | — | — | — | ✅ | — | ✅ | — | ✅ | ✅ | ✅ | ✅ | ✅ |
| picoquic | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — | ✅ | — | ✅ | ✅ | ✅ | ✅ | ✅ |
| ngtcp2 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — | ✅ | — | ✅ | ✅ | ✅ | ✅ | ✅ |
| quic-go | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — | ✅ | ✅ | — | ✅ | — | ✅ | — | ✅ | ✅ | ✅ | ✅ | ✅ |

### 2.2 fiber 作 Client（服务端：ngtcp2 / picoquic / nginx / quiche / quic-go）

矩阵快照 `logs_2026-12-02T20:52:53`（已含 §3.1 窗口化扇出——M 四行绿）；nginx M 与 quic-go R/L2 为 §3.10 Lease 修复后复跑结果（`logs_fix_nginx` / `logs_fix_quicgo_client`，2026-12-03）。

| server ↓ · client = fiber | H | DC | LR | M | S | R | Z | 3 | V2 | C20 | U | E | A | L1 | L2 | C1 | C2 | B | 6 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| ngtcp2 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — | ✅ | — | ✅ | ✅ | ✅ |
| picoquic | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — | ✅ | — | ✅ | ✅ | ✅ |
| nginx | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — | ✅ | ✅ | — | ✅ | — | ✅ | — | ✅ | ✅ | ✅ |
| quiche | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — | ✅ | — | ✅ | ✅ | ✅ |
| quic-go | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — | ✅ | ✅ | — | ✅ | — | ✅ | — | ✅ | ✅ | ✅ |

列缩写：H=handshake；DC=transfer；LR=longrtt；M=multiplexing；S=retry；R=resumption；Z=zerortt；3=http3；V2=v2；C20=chacha20；U=keyupdate；E=ecn；A=amplificationlimit；L1=handshakeloss；L2=transferloss；C1=handshakecorruption；C2=transfercorruption；B=blackhole；6=ipv6；BP=rebind-port；BA=rebind-addr。`—` = 对端/端点能力声明不支持（QIR 按 env 标注，非遗留失败，见 §3.9）。

非 PASS 项逐项归因见 §3。

## 3. 根因分析与修复

### 3.1 M `multiplexing` — 初始流数预告超过判定上限（双向，已修）

- **现象**：`Server set a stream limit > 1000`（matrix log 首行即判定失败）。QIR 要求服务端**边回收边补信用**（MAX_STREAMS 补充），不接受一次性预告整场 2000 并发请求。
- **根因**：`InteropServer.cpp` 初始 `initial_max_streams_bidi = 1024`。
- **修复**：降为 1000（`kInitialMaxStreamsBidi`，注释在位）。服务端 MAX_STREAMS 补信用路径本来就有。
- **客户端侧（fiber client）**：客户端原一口气开 2000 流，其中 ~1000 被对端流控挂起，但客户端从不轮询信用恢复（credit poll），观察为饿死。修复 = 窗口化扇出：`InteropClient.cpp` 以 `kStreamCreditStall=30s` 为界，已发起未成的流由 `kCreditPollInterval=10ms` 的信用轮询推动（`max_local_bidirectional_streams` 供给），`group.add(1)` 逐个落地。五行的 M 最终全绿：ngtcp2/picoquic/quiche/quic-go 四行由窗口化扇出转绿；nginx 行的残余失败为 §3.10 的流回收 UAF，随 Lease 钉住一并修复（`logs_fix_nginx` 复核）。
- **验证**：矩阵重跑（配置级修复，无线元层单元测试可蒸馏；行为由 M 场景判定）。

### 3.2 LR `longrtt` — 空 Handshake 空间的 PTO 永不 armed（客户端，已修）

- **现象**：RTT≈400ms 下客户端握手挂死（对 5 个 server 全部失败）。
- **根因**：客户端 Finished 被不完整 server flight 压住时，Handshake 空间 sent 队列为空；RFC 9002 定时器对空空间不 armed → 客户端静默。放大受限的 server（3× 预算）没有收到任何字节可扩预算 → 双向死锁。
- **修复**：`QuicLossRecovery.cpp` 反死锁 PTO——timer 与 queue 两侧一致加四个门：`Client 角色` + `!handshake_confirmed()` + `handshake_write().ready()` + `largest_received_time > 0`（锚点=该空间最后收到包的时刻，来流推后、静默触发；queue 侧还要求 write keys 就绪，因为 `has_level_send_work()` 不按 key 门控 Handshake 层，无 key 编码会在 datagram 构建处失败）。timer 侧同样加 `handshake_write().ready()` 门（`QuicConnection.h` 为此补了 const 重载）：无 key 的连接 armed 一个永远产不出 probe 的定时器没有意义。
- **触发行为**：到点在空 Handshake 空间排两个 PING probe（`ignore_congestion` + `pto_probe`），喂给 server 的放大预算。

### 3.3 LR 伴随 — PTO probe 重传未确认 CRYPTO 而非叠 PING（客户端，已修）

- **现象**：长 RTT 下首个 PTO 在一个 RTT 之内触发（`kInitialRtt` 定的 997ms），此时首包 CRYPTO（ClientHello）必然未被 ACK。
- **根因**：原实现只排 PING；PING 不能替代 ClientHello 的重传——对端在放大限制下收不到 ClientHello 就无法推进。
- **修复**：`quic_queue_pto_probe_frames` 对非 Application 层、到点的空间做 pop-and-requeue：未确认 CRYPTO 帧直接改作 probe（`ignore_congestion=true, pto_probe=true`，packet 元数据清零），满足"probe 至少一个 ack-eliciting 包"且不叠 PING（RFC 9002 §6.2.2 SHOULD）。原包号保留在 sent 队列语义不变：重复 CRYPTO 由对端重组器去重，旧包号的 ACK 找不到可擦除项是良性的。

### 3.4 A `amplificationlimit` — 同 3.2（客户端，已修）

同根因（空 Handshake 空间反死锁 PTO）：客户端在 server 3× 放大预算耗尽时静默，无 probe 可供 server 记账。修复同 §3.2/§3.3。

### 3.5 BP/BA `rebind-port` / `rebind-addr` — 三层根因（服务端，已修）

20:38 矩阵中 rebind 双场景对 picoquic / quic-go 双双失败。逐层剥离共三个独立根因，全部落在服务端：

**(a) 拥塞门拦截 PATH_CHALLENGE/RESPONSE（两家客户端共同）**

- **现象**：迁移时 cwnd 被主体流量占满，server 对新 4 元组的路径验证定时器到点放弃。
- **根因**：`queue_path_challenge_frame` / `queue_path_response_frame` 产出的帧没有拥塞豁免；拥塞门把它们整个拦下 → 新 4 元组上永远只有 ACK/数据。
- **修复**：两处 `frame->ignore_congestion = true`（RFC 9000 §8.2.1 明确 challenge 不受 cwnd 约束；`build_path_control_datagram` 本来就优先发这些帧）。放大限制不受影响：它是按 datagram 的预算，不是帧标志。
- **验证**：单元测试 `PathValidationFramesBypassCongestionControl`。

**(b) 双 PATH_CHALLENGE 携带不同随机载荷（picoquic 客户端）**

- **现象**：迁移后 ~4µs 内向新路径连发两份 PATH_CHALLENGE，`path.challenge[0]/[1]` 各自 `RAND_bytes` → 两个不同 8 字节值（t=1.003：`be352701c8202402` + `f62ceea41fe9b436`；t=6.000 同型；另有 1242B 垫宽版本发往旧路径，NAT 绑定已失效不可达）。picoquic 只保留单个待答 PATH_RESPONSE 槽（RFC 允许），只应答后到的 challenge；QIR 校验"新路径首包携带的 challenge 值必须被应答"，首包携带的是第一份 → 报 `PATH_CHALLENGE without a PATH_RESPONSE: ['a80faa1b238445c8','be352701c8202402']`。
- **修复**：`start_validation` 单次 `RAND_bytes` 填 `challenge[0]` 并 `memcpy` 到 `challenge[1]`——一对帧同值（RFC 9000 §8.2.1 允许同值重复 challenge；`recv_path_response_frame_with_path` 本就匹配任一槽）。`expire_validation` 重传路径复用同一对值，天然同值。
- **验证**：单元测试 `PairedPathChallengesCarryIdenticalPayload`（含"单份应答即完成验证"断言）；矩阵重跑。

**(c) 20 字节 CID 恰好撞上 tshark 短头解析的猜测上限（quic-go 客户端）**

- **现象**：quic-go 客户端 SCID 为**零长**（`source connection ID (empty)`）→ 我方 server→client 反向包的 DCID 为空。server 侧 trace 反向新流包 0/4294 解密（`Unknown QUIC connection. Missing Initial Packet or migrated connection?`；旧流 211/216 正常）。客户端侧 trace 证明首包确实携带 challenge（client 帧 292/293 各含一份，值 `1d6d3fe603dbd1b8`/`06b7582144ac10bb`，quic-go 帧 320/321 如实应答且其日志可见回显）。判定报错 = `First server packet on new path ... did not contain a PATH_CHALLENGE frame`——包在 dissector 层可见、帧不可见。
- **根因**（对照 wireshark master `epan/dissectors/packet-quic.c` 逐行核对，与本地 tshark 4.7.4 行为一致）：对未知名连接的短头包，dissector 以 `MIN(20, payload−18)` **猜测** DCID 长度并直接查 CID map；**命中即跳过迁移 attach**——`conversation_add_proto_data` + `quic_connection_add_server_endpoint` 只在 `!is_long_packet && !conn` 回退分支的长度递减循环里执行。我方签发的 CID 恰为 20 字节 = 猜测上限 → 客户端正向新流包（DCID = 我方 NEW_CONNECTION_ID 所发 20B CID，seq1 `7dc03864…`、seq2 `7b39b410…`）直连 CID map 命中 → 该会话永不挂 proto data → 反向空 DCID 包既查不到会话也查不到 CID（零长 SCID 因 `if (scid->len)` 守卫从不注册）。
- **控制实验**：ngtcp2 server（签发 15 字节 CID）× quic-go rebind-port 本机 PASS，反向 4145/4145 全量解密；社区矩阵（interop.seemann.io 2026-12-02 轮）quic-go 客户端 BP 对 11/17 server 通过。差异全部在 server 签发 CID 长度一侧。
- **修复**：`kQuicConnectionIdLength` 20 → 8（`include/fiber/quic/QuicConnectionId.h`；SCID/NEW_CONNECTION_ID/Retry 全部经 `generate_connection_id()` 一处签发）。任何严格小于 20 的长度都会让正向新流包的首次查找落空、进入递减循环 → attach 会话。8 亦是 picoquic/s2n-quic 惯例，且满足 RFC 9000 §10.3.1 无状态重置检测的最小 DCID 假设；每包还省 12 字节头。
- **验证**：单元测试 `IssuedLengthStaysBelowDissectorGuessCeiling`（签发长度恒 < 20 且 ≥ 8 的不变式）；`SendsStatelessResetForUnknownShortHeaderDcid` 改用签发长度对齐的 DCID（更长短头 DCID 会在哈希前被截断，reset 永不可能匹配）；矩阵重跑。
- **附带观察（不改）**：新路径首包 27B 未垫到 1200——RFC 9000 §8.2.1 的 padding MUST 带"放大限制不许可"例外；新路径刚收到少量字节时 27B 合法，MTU 验证由 DPLPMTUD 承担。

### 3.6 V2 — 版本表解析上限拒绝真实对端 + 预告顺序不触发升级（客户端，已修）

对 picoquic server（其余 server 行为正确或本就不支持 v2）：

1. **解析上限**：`kQuicMaxVersionInformationEntries = 8`，而 picoquic server 的 `version_information` 携 **13** 个 Available Versions（v1、v2、v2-draft-01、九个 draft 号、两个内部别名）→ 解析失败 → 客户端主动 `CONNECTION_CLOSE(TRANSPORT_PARAMETER_ERROR)`。tshark 用客户端 keylog 解密确认：server flight 完整（SH+EE+Cert+CertVerify+Finished，frame 37 是合法 1-RTT 半程数据），frame 38 是我方三份 CONNECTION_CLOSE（Initial+Handshake×2）——此前"chosen 不一致/flight 截断"两个假设均被证据否定。
   **修复**：上限 8→32（真实部署携带全部历史版本；32 给 picoquic 2× 余量；超限仍是解析失败而非截断）。
2. **预告顺序**：picoquic/ngtcp2 只在**非原始版本排到客户端 Available 列表首位**时才升级连接到 v2。我方原以 [v1, v2] 顺序预告（bootstrap 在前）→ server 永不升级。RFC 9368 §3 的 Available Versions 本就是偏好降序列表。
   **修复**：`InteropClient.cpp` `--versions v1,v2` 语义 = 首个为 bootstrap（Initial 用的连接版本），其余为升级目标按序预告在前、bootstrap 垫底 → 线上预告 [v2, v1]。客户端 wire 版本切换路径（`QuicPacketProcessor.cpp` long-header 版本 != 当前版本且处于 Initial 相位 → `transition_version`）服务端矩阵已验证，此处复用。
- **验证**：单元测试 `ParsesDeploymentSizedVersionInformation`（picoquic 真实 13 版本表 + 33 条拒收边界）、`RejectsMalformedVersionInformation`（边界挪到超 32 上限）；客户端 V2 行矩阵重跑。

### 3.7 路径验证定时器混淆 IoResult 错误通道与 Ok(false)（服务端，已修）

- **现象**：`on_validation_timer` 把 `Ok(false)`（路径验证穷尽被释放、或 MTU 降级触底转 Idle——**正常终态**）当成失败升级为 `close(InternalError)`，恰好杀死按设计工作的路径验证。
- **修复**：`QuicPathManager.cpp` 判定改为 `!expired.has_value()` 才致命。
- **验证**：单元测试 `ValidationTimerTreatsExhaustionAsRoutine`（经 `QuicPathManagerTestAccess` 私有钩子直驱真实回调）。

### 3.8 C2 `transfercorruption` — 经验性关卷（无协议 bug 证据）

80 轮插桩 compose 循环（注入 `[fiber-quic-close]` 探针 + 保留全部 close 站点）零命中；send 路径可达的非 OOM `InternalError` close 仅 `QuicUdpEndpoint.cpp:378` 的 socket-error flush。判定：无我方可复现协议缺陷；矩阵重跑复核。

### 3.9 明确不接线的场景（设计决策，非遗留失败）

- `handshakeloss` / `handshakecorruption`（L1/C1）：QIR 把这两个场景映射到端点的 **`multiconnect`** 子测试（客户端起 ~50 条短连接逐个握手），`run_endpoint.sh` 的 `SUPPORTED_TESTS` 未声明 multiconnect → exit 127 → 标 unsupported。这是**客户端编排能力**（串行多连接模式）而非协议缺口：握手期重传路径已由 LR（longrtt）/L2（transferloss）/S（retry）覆盖。接线属 Phase 3（InteropClient 增加串行多连接模式）。
- `connectionmigration`：见 §1，Phase 3（`preferred_address` + 客户端主动迁移）。
- 各行 `unsupported`（如 quiche server 无 v2、ngtcp2/nginx server 无 ecn、picoquic client 无 v2/keyupdate/chacha20/amplificationlimit）为**对端能力声明**，QIR 依 env 标注，非我方行为。

### 3.10 quic-go 行 R/L2 + nginx 行 M — 客户端流回收 UAF（应用层，已修，三者同根）

- **现象**：quic-go×fiber 的 `resumption`（R）与 `transferloss`（L2）双双以客户端 SIGSEGV（exit 139）告终，崩溃前都打出同一行 `FIBER_ASSERT failed: read_waiter_ == nullptr`（`QuicStreamRecvQueue` 析构断言）；nginx×fiber 的 `multiplexing`（M）则为下载校验失败。ngtcp2/picoquic/quiche 三行同场景全绿。
- **根因（`InteropClient` 流生命周期，非库缺陷）**：`hq_get` 的 reader 协程在 `co_await stream.read()` 挂起期间，连接可以在**同一个收包回调内**"完成并回收"该流——回收触发 destroy 回调 `delete &stream`，而挂起的 ReadAwaiter 仍占着 `read_waiter_` 槽 → 析构命中断言（NDEBUG 下则是恢复执行后的 use-after-free）。`try_attach_local_stream` 按移动接管 adopt lease，本地若不再持有一份，reader 挂起点前后无人钉住存储。ngtcp2/picoquic/quiche 的流回收时序踩不进窗口；quic-go（R/L2 的重传时序）与 nginx（M 的"请求 ACK + 响应整报文完成"模式）恰好踩进。
- **修复**：`hq_get` / `hq_get_early_write` 在挂起点之前 `QuicStream::Lease pin = stream.lease()`；`hq_get_early_read` 改为**按值**把 Lease 带进协程帧（协程帧跨挂起持有所有权——该参数保留 `// NOLINT(performance-unnecessary-value-param)`）。
- **验证**：库侧契约蒸馏测试 `QuicStreamTeardownIoError.AckedFinDatagramRetiresStreamWhileReaderParked`——复刻 nginx 报文形态（ACK+FIN 同报文、reader 的恢复已 POSTED 未执行时 `try_release_stream` 在同一 `recv_stream_frame` 回调内退休流），断言 Lease 钉住存储（destroy 计数为 0）、posted 恢复照常完成读取、pin 释放才真正销毁；三格矩阵复跑全绿（`logs_fix_nginx` / `logs_fix_quicgo_client`）。
- **沉淀教训**：`drain_response` 类跨挂起的流读取，调用方必须自持 Lease；"attach 成功即安全"是错觉——连接的流表回收与 reader 协程恢复是两个独立事件序。

### 3.11 crosstraffic / goodput

测量型场景（QIR `measurements` 通道），非 PASS/FAIL 判定，本报告不纳入验收范围。

### 3.12 fiber×quiche M — 客户端缺陷关卷（无我方协议 bug）

quiche 客户端在 `multiplexing`（1999 请求、10Mbps×15ms 丢包无关的 ns-3 传输）下永久搁浅 99 条请求流的尾部。证据链（`logs_2026-12-02T21:27:28/fiber_quiche/multiplexing`，矩阵原跑 + 3 轮复现搁浅数 63/99/75/57）：

- **客户端**：1900/1999 响应完成。99 条流全部**停发在请求行中途**（平均 ~27B 的请求行只发出 ~15B，fin 从未置位），缺口合计 **1245B**（1999 条完整请求行共 55246B，各流已发净覆盖 54001B；含重传的发射总量 57204B）。挂起字节数秒内再未出现在任何 `tx frm STREAM` 事件里，直至客户端超时。
- **服务端**：收到的每一个字节都被 ACK；终局 mass-ACK 的 gap 区间与 server 实际未收到的 PN 集合**完全一致**（零幻影 ACK——不存在 ACK 未到达字节）；丢包恢复忠实（缺口 PN 全部重传、部分送达后客户端仍不再补发）。server 在 33.17s 发出最后一个 1-RTT 数据包后转入纯 ACK 态，属正常收尾。
- **对照**：ngtcp2×ngtcp2 H+DC 双 PASS（同拓扑同参数）；社区矩阵 quiche 客户端 M 对 15/17 server 通过。
- **我方放大因子（效率观察，非正确性）**：every-2nd-packet 即时 ACK 策略下我方 ACK 包体量约为 ngtcp2 的 12×。实验（`kQuicMaxAckGap` 2→8）把搁浅流 99→14、ACK 包 2189→171，cell 仍失败且正常路径时延上升 → 常量已回退为 2，不改。
- **判定**：quiche 客户端发送调度器缺陷（"已发部分数据、等 ACK 的流"尾部永不调度/不重发）。我方无需修复；ACK 频率属可选的后续调优项。

## 4. 单元测试蒸馏（确定性，无网络时序依赖）

| 测试 | 覆盖修复 |
|------|----------|
| `QuicLossRecoveryTest.PtoRetransmitsUnackedHandshakeCryptoAsTheProbe` | §3.3：probe 即重排的 CRYPTO 本体（非叠 PING），元数据/标志逐项断言 |
| `QuicLossRecoveryTest.EmptyClientHandshakeSpaceArmsAntiDeadlockPto` | §3.2：空空间 timer mode=Pto、delay=997（锚点=largest_received_time），到点排 2 个 PING probe |
| `QuicLossRecoveryTest.EmptyHandshakeSpacePtoRequiresClientKeysAndReceipt` | §3.2 四门：无 key/无锚点/已确认 → timer None |
| `QuicTransportParamsCodecTest.ParsesDeploymentSizedVersionInformation` | §3.6-1：picoquic 真实 13 版本表可解析（chosen=v1、available[1]=v2、available[12]=内部别名） |
| `QuicTransportParamsCodecTest.RejectsMalformedVersionInformation` | §3.6-1：拒收边界移至 33 条（超 32 上限）；顺带覆盖 4 字节对齐/0 版本号/重复参数 |
| `QuicPathManagerTest.ValidationTimerTreatsExhaustionAsRoutine` | §3.7：真实 timer 回调下 Ok(false) 不关连接、Backup 晋升 |
| `QuicPathManagerTest.PathValidationFramesBypassCongestionControl` | §3.5(a)：challenge/response 帧 `ignore_congestion` |
| `QuicPathManagerTest.PairedPathChallengesCarryIdenticalPayload` | §3.5(b)：一对 challenge 同值；单份 PATH_RESPONSE 即完成验证 |
| `QuicConnectionIdTest.IssuedLengthStaysBelowDissectorGuessCeiling` | §3.5(c)：签发 CID 长度恒 < 20（tshark 猜测上限）且 ≥ 8（无状态重置下限） |
| `QuicUdpEndpointTest.SendsStatelessResetForUnknownShortHeaderDcid`（重写） | §3.5(c)：reset token 推导改为按签发长度的 DCID（更长 DCID 在哈希前被截断则永不匹配） |
| `QuicStreamTeardownIoError.AckedFinDatagramRetiresStreamWhileReaderParked` | §3.10：ACK+FIN 同报文内退休流时 Lease 钉住存储、posted 恢复完成读取、pin 释放才销毁（计数式 destroy 回调） |

既有 `QuicTestLoop.h` 同步测试栈（不跑事件循环）驱动；timer 回调走 `QuicPathManagerTestAccess` 私有钩子（沿 `QuicUdpEndpointTestAccess` 惯例）；Handshake key 就绪用 `quic_set_encryption_secret` 直装（32B 零密钥 + `kQuicV1Spec`）。

## 5. 结论与后续

- **协议核心**：矩阵暴露的全部我方缺陷（流数预告、空空间 PTO 死锁、路径验证三层、version_information 上限、验证定时器终态、端点流生命周期）已修复、蒸馏为单元测试并经对抗矩阵复跑验证。
- **剩余非 PASS**：fiber×quiche M 为 quiche 客户端发送调度缺陷（§3.12，证据链闭合）；其余全部为对端能力声明（`—`）或 Phase 3 设计决策（§3.9）。
- **关卷方法论**：每个失败 cell 先抓双侧 pcap + 客户端 TRACE 日志交叉定位（tshark 用客户端 keylog 双侧解密），再做控制实验（ngtcp2 交叉、常量翻转、社区矩阵对照），最后蒸馏确定性单元测试——全程无"改了再跑碰运气"。
- **Phase 3（可选）**：`connectionmigration`（`preferred_address` + 客户端主动迁移）、`handshakeloss`/`handshakecorruption`（multiconnect 接线）；ACK 频率调优（every-2nd-packet 策略的 12× ACK 包体量,§3.12）。
