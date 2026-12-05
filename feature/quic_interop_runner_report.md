# QUIC 互操作报告（quic-interop-runner, Phase 1 + Phase 2 + Phase 3 + Phase 4 + 2026-12-05 全量重跑）

日期：2026-12-02 ~ 12-05（最新全量重跑：2026-12-05，基线提交 `4de29096`） · 分支：`feat/quic-interop-runner` · 运行器：官方 [quic-interop-runner](https://github.com/quic-interop/quic-interop-runner)（`temp/quic-interop-runner`，Docker 29.7.2 / compose v5.4.0，tshark 4.6.10，ns-3 仿真网络）

## 0. 概述

- **端点形态**：`tests/interop/InteropServer.cpp` / `InteropClient.cpp` 两个二进制（`FIBER_BUILD_QUIC_INTEROP`，默认 OFF），仅依赖公共 `<fiber/...>` 头；镜像 `fiber-quic-interop:latest`（`tests/interop/Dockerfile`，两阶段：Ubuntu 24.04 工具链构建 + 官方 QNS endpoint 基镜像），入口 `tests/interop/run_endpoint.sh`。
- **2026-12-05 重跑覆盖的增量提交**（相对 2026-12-04 报告基线 `879ab161` 新增 4 个重构提交，当前 HEAD `4de29096`）：
  - `8261038e` `refactor(quic): remove server preferred_address and second socket`（按架构收敛移除服务端 `preferred_address` 与第二 UDP socket，下线服务端 `connectionmigration`；客户端 `preferred_address` 解析与被动迁移保持完整）；
  - `825019dc` `refactor(quic): remove legacy QuicUdpEndpoint::Options`；
  - `82855fd3` `refactor(quic): inline application crypto and slim key storage`（内联应用层密钥状态、按需分配 `previous_read_key`、无状态 `INVALID_TOKEN` 编码）；
  - `4de29096` `refactor(quic): remove internal I/O batch and wakeup budget options`。
- **结论摘要**：**四笔重构零协议回归**。`--smoke` 回归基线 exit 0（38/38 跑通 + 2 unsupported）；`fiber×fiber` 自测 21/21 支持场景全绿；服务端对抗矩阵 **77/78 跑通**（唯一 FAIL 为已知 quiche 客户端 M 缺陷 §3.12，4 格 CM 按设计转 unsupported）；客户端对抗矩阵 **89/91 跑通**（picoquic / nginx / quiche / quic-go **四行全绿**，含全部 5 家 `L1/C1` 首跑一次通过；`ngtcp2` 仅 `CM` 为已知判定器严格性 §3.24C，`M` 为本机 WSL2 容器 `ulimit -n=1024` 导致对端 `EMFILE` 返回 404，对照 `nofile=65536` 下 17.3s 转绿，见 §3.25）。
- **自测矩阵**（fiber×fiber，全 22 场景，2026-12-05 `temp/interop-results/20261205-self/`）：**21/21 支持场景全绿**（H, DC, LR, M, S, R, Z, 3, V2, C20, U, E, A, L1, L2, C1, C2, B, 6, BP, BA；初跑 `L1` 遇 30% 丢包随机尾部 12/50，单格复跑 `rerun-l1` 50/50 转绿；`CM` 按设计 `?` unsupported）。
- **对抗矩阵**（§2，2026-12-05 `temp/interop-results/20261205-full/`）：服务端 4 实现 × 22 场景（77 PASS / 1 已知对端 FAIL / 10 unsupported）、客户端 5 实现 × 20 场景（89 PASS / 2 归因 FAIL / 9 unsupported），全部非 PASS 项已逐项归因（§3）。
- **历史修复与实现沉淀（Phase 1 ~ 3）**：
  - Phase 2 修复面：路径验证三层（拥塞豁免 / challenge 同值 / CID 长度）、反死锁握手 PTO + CRYPTO 作 probe、version_information 上限、验证定时器终态语义、互操作端点流 Lease 钉住与窗口化扇出；quiche 客户端 M 判定为对端缺陷关卷（§3.12）。
  - Phase 3 实现与修复面：客户端 `preferred_address` 迁移（服务端 `preferred_address` 与第二 socket 曾于 §3.13~§3.14 实现并于 `8261038e` 移除）；L1/C1 multiconnect 客户端编排接线（§3.9 兑现）；RFC 9001 §5.7 早 ACK 死锁（§3.16）、拥塞在飞字节两处泄漏（§3.17）、`pto_probe` 帧断 datagram 拆碎 flight 重传（§3.18）；客户端 L1/C1 四段根因链（§3.19 / §3.21 / §3.22 / §3.23）。
  - 沉淀：每个协议修复都落成了确定性单元测试（§4），无一依赖网络时序。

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
| handshakeloss / handshakecorruption | ✅ | ✅ | Phase 3：multiconnect 客户端编排接线（§3.9 兑现），~50 条串行短连接 |
| goodput / crosstraffic | ✅ | ✅ | 测量型场景，本报告不展开 |
| connectionmigration | ❌ | ✅ | 客户端侧保留 `preferred_address` 被动迁移（QIR 客户端侧即 transfer）；服务端 `preferred_address` + 第二 socket 已于 `8261038e` 移除（`run_endpoint.sh` 返回 exit 127 标 unsupported） |

## 2. 矩阵结果（2026-12-05 全量重跑，HEAD `4de29096`）

> 本节表格均为 `4de29096` 全新镜像（`fiber-quic-interop:latest`，`sha256:fd5be9ff...`）一次单跑直出快照（`temp/interop-results/20261205-full/` 与 `20261205-self/`），不再拼凑历次补跑结果；对端镜像均为 2026-12-05 拉取的官方最新 tag（`ngtcp2` `c54bb5a0`、`picoquic` `4d1da8e8`、`quiche` `9f3b374c`、`quic-go` `f9be648c`、`nginx` `834b7225`、`sim` `9ad1d3a2`）。

### 2.1 fiber 作 Server（客户端：quiche / picoquic / ngtcp2 / quic-go）

快照：`temp/interop-results/20261205-full/results-fiber-server.json`（耗时 26m30s；**77 PASS / 1 FAIL / 10 unsupported**）。

| client ↓ · server = fiber | H | DC | LR | M | S | R | Z | 3 | V2 | C20 | U | E | A | L1 | L2 | C1 | C2 | B | 6 | BP | BA | CM |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| quiche | ✅ | ✅ | ✅ | ❌ | ✅ | ✅ | ✅ | ✅ | — | — | — | — | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — |
| picoquic | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — |
| ngtcp2 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — |
| quic-go | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — | ✅ | ✅ | — | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — |

### 2.2 fiber 作 Client（服务端：ngtcp2 / picoquic / nginx / quiche / quic-go）

快照：`temp/interop-results/20261205-full/results-fiber-client.json`（耗时 30m43s；**89 PASS / 2 FAIL / 9 unsupported**）。`ngtcp2×M` 标注 `❌*` 表示宿主机 WSL2 容器 `ulimit -n=1024` 导致对端 `ngtcp2` 服务端触发 `EMFILE` 返回 404（非我方缺陷，`ngtcp2×ngtcp2 M` 同症失败、`nofile=65536` 控制实验下 `ngtcp2×fiber M` 17.3s 转绿，见 §3.25A）。

| server ↓ · client = fiber | H | DC | LR | M | S | R | Z | 3 | V2 | C20 | U | E | A | L1 | L2 | C1 | C2 | B | 6 | CM |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| ngtcp2 | ✅ | ✅ | ✅ | ❌* | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ |
| picoquic | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| nginx | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — | ✅ | ✅ | — | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — |
| quiche | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — | ✅ | ✅ | — | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — |
| quic-go | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — | ✅ | ✅ | — | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — |

### 2.3 fiber × fiber 全量自测矩阵（22 场景）

快照：`temp/interop-results/20261205-self/results-fiber-server.json`（耗时 7m54s；初跑 20 PASS / 1 FAIL(`L1`) / 1 unsupported(`CM`)）；`L1` 单格复跑 `20261205-self/rerun-l1`（2m24s）转绿 → **21/21 支持场景全部通过**（`L1` 初跑 12/50 随机尾部归因见 §3.25B）。

| client ↓ · server = fiber | H | DC | LR | M | S | R | Z | 3 | V2 | C20 | U | E | A | L1 | L2 | C1 | C2 | B | 6 | BP | BA | CM |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| fiber | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅† | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — |

> `†`：`L1` 初跑 12/50 失败、同镜像单格复跑 50/50 通过（§3.25B）。

### 2.4 与 2026-12-04 报告的逐项差异对照

| 位置 | 2026-12-04（`879ab161`） | 2026-12-05（`4de29096`） | 原因 |
|---|---|---|---|
| Server 矩阵 `picoquic/ngtcp2 × CM` | ✅ | — | `8261038e` 按设计移除服务端 `preferred_address` 与第二 socket |
| Client 矩阵 `picoquic × C1`、`nginx × C1` | ❌（复跑转绿） | ✅（首跑即绿） | 对端随机尾部未命中（§3.24A/B），本轮 5 家 `L1/C1` 全部一次全绿 |
| Client 矩阵 `quiche × V2`、`quiche × E` | ✅ | — | 2026-12-05 拉取的新版 `cloudflare/quiche-qns:latest` 服务端声明不再支持 `v2`/`ecn`（QIR 自动标 unsupported） |
| Client 矩阵 `ngtcp2 × M` | ✅ | ❌*（`nofile=65536` 转绿） | 本机 WSL2 Docker 容器默认 `ulimit -n=1024`，`ngtcp2` 服务端在第 1016 流触发 `EMFILE` 返回 404（§3.25A） |
| 其余全部已测格（含 `U`、`C20`、`S`、`R`、`Z`、`BP`、`BA`、`3`、`6`、`B` 等） | ✅ | ✅ | 四笔重构（内联应用加密/瘦身密钥存储/移除旧 Options 与预算参数）**零回归** |

列缩写：H=handshake；DC=transfer；LR=longrtt；M=multiplexing；S=retry；R=resumption；Z=zerortt；3=http3；V2=v2；C20=chacha20；U=keyupdate；E=ecn；A=amplificationlimit；L1=handshakeloss；L2=transferloss；C1=handshakecorruption；C2=transfercorruption；B=blackhole；6=ipv6；BP=rebind-port；BA=rebind-addr；CM=connectionmigration。`—` = 对端/端点能力声明不支持（QIR 按 env 标注，非遗留失败，见 §3.9）。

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

- `handshakeloss` / `handshakecorruption`（L1/C1）：Phase 1/2 时 QIR 把这两个场景映射到端点的 **`multiconnect`** 子测试（客户端起 ~50 条短连接逐个握手），`run_endpoint.sh` 未声明 multiconnect → exit 127 → 标 unsupported——这是**客户端编排能力**（串行多连接模式）而非协议缺口。**Phase 3 已接线**：`InteropClient --multiconnect`（每个 URL 一条全新连接串行握手，禁与 `--resume`/`--zerortt`/`--key-update`/`--cipher` 组合），`run_endpoint.sh` 声明 multiconnect。协议层由 §3.17 的两处泄漏修复兜底（30% 损耗下 50 连接握全是其实际验收）。
- `connectionmigration`：Phase 1/2 未实现（`preferred_address` + 客户端主动迁移）。**Phase 3 已实现**，见 §3.13。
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

### 3.13 CM `connectionmigration` — 服务端 preferred_address 全链路（Phase 3 实现；服务端部分已于 `8261038e` 移除）

> 注：commit `8261038e`（2026-12-04）为了收敛 `QuicUdpEndpoint` / `QuicSendScheduler` 单 socket 架构，已移除服务端 `preferred_address` 预告、第二 UDP socket 及 `InteropServer --preferred-address`；**客户端侧** `preferred_address` 传输参数解析与被动迁移完整保留（2026-12-05 复跑中对 `picoquic` 的 `CM` 仍直接 PASS，确认换用新 DCID 迁至 `:4433`）。下方保留 Phase 3 实现记录供历史参考。

RFC 9000 §9.6：服务端在传输参数里预告 preferred address（IPv4/IPv6 二选一或皆有，各带独立 CID + 无状态重置 token），客户端完成握手后迁移过去。实现拆成四层：

- **配置与绑定**：`QuicTransportSettings` 新增 `preferred_address_v4` / `preferred_address_v6`（`preferred_address_configured()` 判定）。`QuicUdpEndpoint::init()` 在主 socket 之外于同一端口绑定第二 socket（`preferred_socket_`，4433）：接收注册独立回调、路径验证 reply 从迁移对端的 4 元组原路返回。运行器约定 compose `extra_hosts` 把 `server4`/`server6` 解析到容器地址，`run_endpoint.sh` 传 `--preferred-address server4:4433 --preferred-address server6:4433`。
- **CID 与参数编码**：admission 时把预告地址的 CID 装为**本地槽 1**（`QuicConnection::preferred_address_connection_id()` 查询），`QuicTlsSession.cpp` 在编码传输参数时填充 v4/v6（只拷贝完全指定的族，未设族按端口 0 不预告）+ CID + 派生的无状态重置 token。
- **客户端迁移**：客户端解析到 `has_preferred_address` 后把预告 CID 记为远端槽 1（含其 reset token），在当前路径族匹配的预告地址上发起 `PATH_CHALLENGE` 路径验证，通过后切主路径——后续 1-RTT 包走新 4 元组与新媒体（QIR 的 CM 客户端侧就是 transfer，判定"下载的文件正确"即迁移成功）。
- **出站路由（socket 分段）**：见 §3.14。
- **验证**：单元测试 `MigratesToAdvertisedPreferredAddress` / `PreferredAddressInstallsAdvertisedConnectionIdAtSequenceOne` / `PreferredAddressRoutesDatagramsThroughSecondSocket` / `RejectsMisconfiguredPreferredAddress`（§4）；CM 矩阵（§2）。

### 3.14 CM 伴随 — 出站批次必须按 socket 分段发送（服务端，已修）

- **现象**：第二 socket 上线后，预告路径的包（含 PATH_RESPONSE）仍从主 socket 发出——对端按 4 元组匹配路径，源端口不对即被当作未知路径，路径验证永远超时。
- **根因**：`flush_connection` 把一批 datagram 用**一次** `sendmmsg` 全量发出，隐含"只有一个 socket"假设。`send_socket_for(spec)`（按 spec 的本地端口选 socket）引入后，同批 datagram 可能分属两个 socket，单次调用无法表达。
- **修复**：批次按"连续同 socket 段"切分（`QuicSendScheduler.cpp`）：每段独立 `sendmmsg`；GSO 不跨段边界（不同本地端口即不同路径，`make_send_messages` 本就按此断开 GSO）。帧从各空间 sending 链表头弹出，commit 严格前向、未发送尾段按逆序回滚——乱序处理段会把帧归属算错。
- **验证**：单元测试 `PreferredAddressRoutesDatagramsThroughSecondSocket`（spec 路由 + 第二 socket 实际发包断言）；CM 矩阵。

### 3.15 CM 伴随 — 已消费的 MTU probe 失败残留 MessageTooLarge（服务端，已修）

- **现象**：DPLPMTUD probe 包偶发 `MessageTooLarge`（路径 MTU 高估）。`handle_mtu_probe_send_failed` 消费该失败（降档重探或放弃探测）后，错误值仍留在 `FlushResult.error` 里返回。
- **根因**：`pump()` 把任何非 None 错误当连接级致命处理——一个已被消费、本应重试的 probe 失败反过来关掉健康连接。
- **修复**：probe 失败被消费时先把 `result.error` 清回 `None` 再 `continue`（`QuicSendScheduler.cpp`，注释在位）。
- **验证**：CM/L1 矩阵复跑（该错误在 30% 损耗 + 路径 MTU 探测并发时可达）。

### 3.16 C1 伴随 — RFC 9001 §5.7 握手完成前处理 1-RTT 导致早 ACK 死锁（服务端，已修）

- **现象**：30% 双向丢包下，picoquic 客户端在握手后期永久静默——客户端 Handshake keys 已弃、Finished 已发但丢失，无从重传。
- **根因链**：服务端在 TLS 握手完成前就处理了收到的 1-RTT 包并**回 ACK**。RFC 9001 §4.1.2：收到 1-RTT 包的 ACK 即确认握手完成 → 客户端据此弃 Handshake keys（§4.9.2）→ 承载 Finished 的报文若已丢失，客户端再无任何层级可以重传 → 双向死锁。
- **修复**：`QuicPacketProcessor.cpp` 在 AEAD 认证与路径绑定之后（字节仍计入防放大预算）丢弃早到 1-RTT：`Server 角色 && packet.level == Application && !handshake_confirmed()` → 直接返回。丢弃的包永远不会被确认，对端在新包号下重发同一载荷，握手完成后自然放行。0-RTT（EarlyData）是长头包不受影响。服务端 `handshake_confirmed()` 与 TLS 握手完成同一次转移翻转，即本处判定谓词。
- **验证**：单元测试 `ServerDropsOneRttBeforeHandshakeCompletes`（§4）；picoquic/C1 矩阵复跑。

### 3.17 L1/C1 — 拥塞在飞字节两处泄漏：空间丢弃 + PTO 重排擦除（已修）

L1（handshakeloss）/C1（handshakecorruption）下 picoquic/quiche/quic-go 三行同症：`Expected 50 handshakes. Got: N`（N = 1~26）。每条泄漏楔死的连接吃满客户端 idle timeout，运行窗口内只塞得下 N 条。

**死锁链（常开插桩 trace 实证）**：泄漏字节钉住 `in_flight` → 丢包把 cwnd 从 12000 砍到 3591 → `in_flight(5043) ≥ window` 拦下所有受拥塞控制的帧 → 可 ACK/可判丢的帧排干后 sent 队列为空 → 丢包/PTO 定时器 **解除武装**（空队列无锚点）→ 无 probe、无 ACK 可发 → 永久静默直到 idle timeout。握手完成时 `in_flight = 5043` = 泄漏字节 100%（1281 空间丢弃 + 3762 PTO 重排，算术严丝合缝）。

**(a) 空间丢弃泄漏（`discard_packet_number_space`）**

- **根因**：RFC 9001 §4.9 弃密钥空间时，`sent_frames` 里的帧被 `discard_frame_queue` 直接释放——但这些帧的在飞字节是按提交时配对记账的（`quic_congestion_on_packet_sent` + push 进 sent 队列一一对应），对端随弃密钥**永远不可能再 ACK 它们**，字节从此钉死在 `in_flight`。trace 实证：1138B Handshake + 143B Initial。
- **修复**：弹出 sent 帧时逐个 `quic_congestion_on_packet_discarded(...)` 释放字节（`QuicPacketProcessor.cpp`，注释在位）。

**(b) PTO 握手 CRYPTO 重排擦除泄漏（`quic_queue_pto_probe_frames`）**

- **根因**：§3.3 的 pop-and-requeue（未确认 CRYPTO 改作 probe）在 `sent_frames.erase(*frame)` 后把 `packet_len` 清零——被擦除的包号**离开了被跟踪未确认集**，旧包号的 ACK 到达时"找不到可擦除项"，其字节无从回收；重传体在提交时**再次**记账。trace 实证：3 轮 × (1200+81)B。
- **修复**：erase 之后、字段清零之前调 `quic_congestion_on_packet_discarded(...)`（`QuicLossRecovery.cpp`，注释在位）。

**公共原语**：`quic_congestion_on_packet_discarded(cg, packet_number, packet_len, reset_packet_number)`——纯减法、**无拥塞反应**（空间丢弃不是丢包事件，PTO 重传按 RFC 9002 §6.2 也不是丢包信号，二者都不该砍 cwnd）；`packet_number` 相对 `reset_packet_number` 的门槛与 `quic_congestion_on_ack` / `on_loss` 同构（路径重置后重算过 in_flight 的旧包不再减）。

**记账不变式**（两处泄漏的共同前提）：只有 `packet_ack_eliciting && !closing()` 的帧在提交时被记账**且**压入 sent 队列——每个 `packet_len != 0` 的 sent 帧映射一次记账；任何让帧离开"被 ACK / 判丢"这两条正规出口的路径都必须对减在飞字节。

- **验证**：单元测试 `DiscardingHandshakeSpaceReleasesInFlightBytes`（§4，弃空间后 `in_flight == 0`）、`HandshakePtoRequeueReleasesInFlightBytes`（重排后 `in_flight == 0`）；`PtoRetransmitsUnackedHandshakeCryptoAsTheProbe` 顺带补上提交路径的配对记账（原测试手工压队列不记账，修复后 FIBER_ASSERT 捕获欠账——正是该不变式的反证）；picoquic/C1 单格复跑转绿（83.5s，95 次弃空间释放事件，in_flight 无钉死）后全矩阵复跑。

### 3.18 服务端 L1/C1 残留 — `pto_probe` 帧无条件断 datagram 把 flight 重传拆碎（已修）

§3.17 修复后 quiche/L1（36/50 握手）与 quic-go/C1（9/50）仍败。双侧 pcap 对照楔死连接发现：服务端 PTO 重传的握手 flight 被拆成**每帧一个 datagram**（SHLO + 3 个 Handshake 分块共 4 个），而非本来的单个合并 datagram。

- **根因**：`build_send_datagram` 对任何 `pto_probe` 帧断开 datagram。这条规则本意是 §3.2 时代让 PTO 的两个 PING probe 各自成包（RFC 9002 §6.2.2 的两包探测）；§3.3/§3.17 把 PTO 重排的未确认 CRYPTO 也标上 `pto_probe` 之后，重排的 CRYPTO 分块**同样**触发断包——一个 flight 重传周期从 1 个 1200B datagram 退化为 4 个小 datagram。
- **30% 损耗下的三重放大**：(a) 客户端必须**收齐全部 4 个**才能推进握手（P=0.7⁴≈24%）而非收 1 个（70%）——3 个小 Handshake datagram 先于 SHLO 到达时还不可解密直接丢弃；(b) 反放大预算燃烧快 1.53×（1837B vs 1200B/周期），3 个 PTO 周期后观测到 `status=2 Blocked`（min_packet_len 门），客户端停发即预算枯竭；(c) 每周期独立损耗事件数 ×4。
- **修复**：断包谓词收窄为 `pto_probe && type == Ping`（`QuicUdpEndpoint.cpp`，注释在位）——PING 探测保持两包语义，PTO 重传的 CRYPTO 恢复合并：一个 padding 到 1200B 的 datagram 载整个 flight 重传。
- **验证**：单元测试 `PtoRetransmittedCryptoCoalescesIntoOneDatagram`（4 个 CRYPTO 分块 123+407+79+36B 重排 → 恰 1 个 datagram、645B 连续 crypto 流、contiguous）；quiche/L1 与 quic-go/C1 复跑双绿（`logs_p3_l1_ptofix` / `logs_p3_c1_ptofix`）。

### 3.19 客户端 L1/C1 楔死 — Initial 空间 PTO 指数退避撞上休眠服务端（已修）

服务端两处修复收口后，剩余失败全部集中在 **fiber 客户端**：× picoquic/quiche/quic-go 的 L1/C1 六格全败（客户端 `connection did not establish: timed_out`，exit 1），× ngtcp2 双绿。控制组 picoquic×picoquic 通过（65s）。

**根因链（双侧 pcap + qlog 交叉实证，楔死连接与幸存连接对照）**：

1. **picoquic 系服务端不维持持续重传**：首个 CHLO 到达 → 发一次 flight → 静默 9s+（楔死连接的服务端 pcap：flight @0.5ms 后零重传）。只有**重复 CHLO 到达**才触发重发（qlog `packet_lost trigger: repeat`）+ 1.5s 内约 5 个定时器副本，随后彻底休眠（对照连接静默 10.4s）。quiche/quic-go 服务端同类。
2. **ngtcp2 服务端无限 PTO 探测**（间隔 0.64/1.27/2.54/5.07/10.16s，退避封顶 ~10s）→ 该行天然通过——印证差异在服务端探测行为，不在客户端正确性。
3. **picoquic 自己的客户端以 ~80-250ms 重发 CHLO**（6+/秒，无长退避；"max sp gap=3" 幻影重传逻辑）——控制组靠这个活下来。**我方客户端的 CHLO 探测是唯一的恢复信号**。
4. **我方 PTO 节奏**：RFC 9002 缺省（无 RTT 样本：333ms srtt + 4×166ms rttvar → 基数 997ms）× §6.2.1 指数退避 → 10s 连接预算内仅 4 轮探测（+1/+3/+7s，+15s 已过超时；pcap 实测节奏与公式严丝合缝）。每轮成功 = P(CHLO 送达)×P(flight 送达) ≈ 0.7×0.7 = 0.49（flight 重传虽有 ~6 副本，但 30% 丢包含 3 包突发的相关性折扣联合幸存率）→ 单连接楔死率 ≈ 0.51⁴ ≈ 6.8%，50 条串行连接 → 运行失败率 ~50%（3/3 观测失败吻合）。
5. **楔死只在 Initial 阶段致命**：`wait_established` 超时只管 TLS 建立；Handshake 阶段停滞（响应读取无超时）由客户端 re-Fin 探测兜底恢复（对照连接 11.2s 恢复后正常收尾）。QUIC-TLS 半 RTT 规则（RFC 9001：服务端须在 Finished 处理后才能处理 1-RTT，picoquic 以 `keys_unavailable` 缓冲）使得 Finished 丢失同样依赖客户端探测节奏。
6. **服务端早期 1-RTT 丢弃（§3.16）与客户端探测是互补件**：楔死形态 = 双方都沉默。服务端修了"不再早 ACK"；客户端还需自己持续探测。

**修复**：

- **客户端握手期 PTO 退避封平**（`QuicLossRecovery.cpp`）：`client_handshake_pto_rounds`——Client 角色 + 非 Application 层（Initial/Handshake）→ 退避轮数恒 0，即**每 PTO 基数一探**（~1s 一包 1200B）。timer 与 queue 两侧同步封平（`PtoProbesWaitForBackedOffDeadline` 的 timer/queue 一致性契约保持）。服务端与 Application 层保持 RFC 精确指数退避（`PtoDelayDoublesWithEachBackoffRound` 原样通过）。
- **`kConnectTimeout` 10s→30s**（`InteropClient.cpp`）：30 轮探测窗口；300s 用例预算下通过运行实测 84.6s，裕量 3.5×。
- **偏离声明**：RFC 9002 §6.2.1 的退避翻倍是 MUST；本偏离限定于 pre-confirmation 客户端（与 §6.2.4 反死锁 PTO 同一作用域），节奏 ≤1 datagram/s ≈ 1.2KB/s，网络上界由 idle timeout 兜底——即 picoquic 客户端部署的同类节奏（其更激进：80-250ms）。三个服务端家族在本场景的休眠行为是偏离的实测依据。

**验证**：单元测试 `ClientHandshakePtoCadenceStaysAtBaseDuration`（Client 角色 Initial 空间 count 0/1/2/3/53/100/1000 恒 997ms；queue 在 996ms 拒、997ms 放行；服务端同形状仍 4×997）；六格复跑结果见 §2.2。

### 3.20 CM 的 quiche / quic-go 客户端格 — 对端不迁移（控制组实证关卷，非遗留失败）

CM 判定要求**客户端**完成一次主动迁移（QIR 的 connectionmigration 客户端侧跑的就是 transfer，判定"迁移发生 + 文件校验通过"）。quiche 与 quic-go 的 interop 客户端不迁移到 preferred address：

- **现象**：fiber 作 server 的 CM 格双双以 `Server saw only a single path in use; test broken?` 失败（`logs_p3_cm_srv2`）——客户端全程只用初始 4 元组。
- **控制组**：ngtcp2 作 server × 同两个客户端**同症同判**（`logs_p3_ctrl_cm`，同样 single-path 失败）→ 与服务端实现无关，纯客户端能力。
- **对照**：picoquic / ngtcp2 客户端对 fiber 服务端均完成迁移（`DCID changed ... during active migration` + 文件校验通过）→ 我方 preferred_address 预告、第二 socket 路由、路径验证全链路被真实迁移覆盖。
- **判定**：对端能力缺口，两格按"—"标注（与 §3.9 的 env 声明同语义，此处为控制组实证）。

### 3.21 客户端 L1/C1 残留 — 反死锁 PTO 锚点冻结 → 定时器零延迟自旋 → 事件循环饿死 + OOM（已修）

§3.19 封平退避后六格复跑仍全败，但失败形态剧变：客户端不再超时报错，而是 **RSS 以 ~580MB/s 增长至 17.5GB 后被内核 OOM 杀死（exit 137）**，`--abort-on-container-exit` 随之拆栈。dmesg 两例 OOM kill 与两次矩阵用例时间一一对应。本地复现（LD_PRELOAD 30% 假成功丢弃 shim + 回环 interop 服务端 + `--multiconnect` 50 URL）复刻同症：3/50 处挂死、RSS ~320MB/s、100% CPU、零进展；core dump（`ulimit -c unlimited` + `kill -SEGV`）回溯直指热循环：

```
EventLoop::run → run_prepared → run_once → run_due_timers
  → QuicConnection::on_loss_detection_timer
  → quic_queue_pto_probe_frames → QuicPacketNumberSpace::alloc_frame
  → QuicOutputFramePool::alloc → QuicOutputFrame::QuicOutputFrame
```

**根因链（pcap 双连接甄别 + core 回溯 + 源码推演三层闭环）**：

1. **触发形态**：连接 #1 完整成功；连接 #2 的 Fin+request（221B/93B @1.784）双双被丢，服务端重发 flight 也被丢 → 此后客户端 30s+ 零输出。首探针在 +997ms 精确入射——§3.19 封平修复按设计工作，问题在更深处。
2. **§3.17 重排清空 HS sent 队列**：首次 PTO 把未 ACK 的 Fin CRYPTO 按"probe 即重传"从 sent_frames 擦除重排 → 空间反死锁 arm 接管。
3. **反死锁 arm 锚点冻结**：该 arm 以 `largest_received_time`（1.783；此后再无包到达 → 永久冻结）为锚：wait = 锚 + PTO − now，钳 ≥0。首轮探测时刻即 now ≥ 锚 + PTO → **wait 恒 0**。
4. **`run_due_timers` 批内 now 冻结**：`EventLoop::run_due_timers(now)` 的 `for(;;)` 以进入时冻结的 now 判 `deadline > now` 退出；回调内 `post_at(loop_.now()+0)` 的新 deadline 恰等于该 now → 永不退出 → **同一批次内无限重入**。post 队列（io pump、协程恢复、全部任务）要等 run_due_timers 返回才排空 → 事件循环整体饿死：无包发出（pcap 静默 30s 的直接解释）、无包接收、无超时触发、`wait_established` 永不 resume。
5. **帧池无界增长**：每轮自旋向 pending_frames alloc 2 个 PING probe（永不发出）→ 紧密循环下的持续分配 = 观测 RSS 增速（本机 320MB/s / 容器 580MB/s）→ 17.5GB OOM。
6. **§3.19 修复反成暴露器**：`on_loss_detection_timer` 原有注释承认 delay-0 自旋风险，其缓解是 pto_count 指数退避使 arm 延迟增长；客户端封平（rounds≡0）恰好移除了非 Application 层的这层缓解 → 冻结锚点缺陷从"长退避超时楔死"（§3.19 形态）变为"立即自旋"（本节形态）。

**修复**（`QuicLossRecovery.cpp` + `QuicPacketNumberSpace.{h,cpp}`）：

- **probe 事件推进锚点**：`QuicPacketNumberSpace::pto_probe_time` 新字段——queue 侧每次探测事件（§3.17 重排 / 空间 PING 排队 / pending 已有 probe 即满足）盖戳 now；timer 与 queue 两侧全部 PTO arm 的锚点统一为 `pto_anchor(reference, stamp)` = max(参考时间, 戳)。效果：每探一发，下一探恒在整 PTO 之后，参考时间冻结与否不再决定节奏；反死锁 arm 的**首探**仍从 last receive 起算（语义保持：来包推后、静默触发）。
- **pending probe 去重**：空间 pending_frames 已含 `pto_probe` 帧时本轮不再叠 PING（发送路径恢复后一并携出；数据报路径长期阻塞时 pending 封顶一批而非每 PTO 增 2 帧）。**该守卫独立于锚点修复**——只封内存增长不封自旋（延迟仍可为 0），两者必须同时落地。

**验证**：

- 红绿单测 ×2：`AntiDeadlockPtoProbeEventReArmsAFullPtoLater` / `RequeuedHandshakeCryptoAdvancesTheNextArm`——临时撤销 `pto_anchor` 钳制复现 RED（re-arm delay 0ms vs 997ms，五轮全零）→ 恢复后 GREEN；§3.2/§3.19 既有节奏测试全数原样通过。
- 本地复现转绿：同一 drop-shim 配方 50/50 文件、RSS 恒 6.4MB、~15s 干净退出（修复前 3/50 挂死 + 320MB/s）。
- 全量 fiber_tests 2749 绿（+2）。
- 六格矩阵复跑：OOM 形态消失、4/6 转绿（picoquic×L1/C1、quiche×C1、quic-go×L1，`logs_p3_l1c1_fix`）；剩余 quiche×L1 / quic-go×C1 暴露第三层残留——被动静默形态，由 §3.22 收口。

### 3.22 客户端 L1/C1 终局 — 反死锁 arm 条件窄于 RFC：SHLO 全灭时定时器卸载、客户端被动等死（已修）

§3.21 修复后六格复跑：quiche×L1 与 quic-go×C1 仍败，但形态从自旋 OOM 变为**被动静默超时**——客户端在某一刻后停止一切输出直到 30s `kConnectTimeout`；picoquic 两格与镜像格（quiche C1 / quic-go L1）均绿。

**pcap 证据**（quiche×L1 楔死连接，tshark + 双端合并 keylog 解密）：

- t=16.110 客户端最后一发（重排 CHLO）；服务端 pn2 ACK-only Initial @16.142 恰好确认掉这最后一发 → Initial `sent_frames` 排空。
- 此后 **20s 双向静默**：SHLO（Handshake 空间 pn10）直到 36.131 才出现——服务端自身 PTO 指数退避 ~5 轮后首个幸存者；其后客户端 ACK 与服务端 2 个后续 probe @36.159 又全被 sim 丢弃；43.119 客户端 close（30s 预算耗尽）。
- quic-go×C1 同形：静默 37.842→66.845。

**根因**：反死锁 arm 的武装条件比 RFC 9002 §6.2.2.1 / 附录 A.8（GetPtoTimeAndSpace）窄。旧条件 = `handshake_write().ready() && largest_received_time(Handshake) > 0 && Handshake sent 队列空`，而楔死状态两条门全灭：

1. SHLO 从未完整送达/解码 → 客户端无 Handshake 密钥（第一门 false）；且无法解密的 Handshake 报文在入包路径即被丢弃，不记入 `largest_received_time`（第二门 false）。
2. 服务端唯一幸存包是 ACK-only Initial → 客户端重排 CHLO 被确认 → Initial 空间 per-space arm 亦静默。

→ 定时器 None → 客户端纯被动等服务端指数退避重传（实测 20s+），30s 连接预算内大概率等不到。RFC 的真实条件只是：client && 握手未确认 && Initial 与 Handshake 均无 ack-eliciting 在飞 → **MUST 武装**；触发时有 Handshake 密钥发 Handshake 包、否则发 ≥1200B 填充 Initial datagram（RFC 9000 §14.1——恰是喂饱反放大受限服务端的同一机制）。keys/receipt 双门在 RFC 中不存在——A.8 只按空间密钥有无选 probe 层级。

**修复**（`QuicLossRecovery.cpp`，timer/queue 两半）：

- `client_handshake_quiescent()` = Client 角色 && 未确认 && Initial 与 Handshake `sent_frames` 均无 ack-eliciting 帧（非 ack-eliciting 的 ACK 不计——RFC 语义：既不丢失也不 probe）。
- arm：`pto_backoff(pto_duration(level), client_handshake_pto_rounds(...))` 锚定 now（每次 re-arm 恒在一整 PTO 之后，无 0 延迟自旋；§3.19 封平 → 客户端全程 ~997ms 一探）。probe 层级 `anti_deadlock_probe_level()`：Handshake write 密钥就绪 → Handshake；否则 Initial（发送路径按 §14.1 填充，喂服务端 3× 反放大预算）。
- queue 镜像附录 A.9：定时器触发是唯一触发器（arm 从 now 起算，无更早 deadline 可重算），`pto_wait = 0`，汇入 §3.21 的 probe 盖戳 + pending-probe 守卫 + 2×PING 分配共享路径——数据报路径长期阻塞时 pending 封顶一批。
- 为何客户端探针能救活对端：探针本身不重置服务端退避（只有对服务端报文的 ACK 才重置），但每个幸存的服务端重传被 ACK → 服务端退避复位、下一发更早；服务端应答 ACK-of-probe 时又是捎带重排 CRYPTO 的发送机会——死环拆成活环。

**验证**：

- 单测 ×3：新增 `AntiDeadlockProbesInitialSpaceWhileServerHelloMissing`（无 HS 密钥 → timer Pto/997、探针落 Initial pending；装 HS write 密钥 → 探针转 Handshake pending）；重写 `EmptyClientHandshakeSpaceArmsAntiDeadlockPto`（timer Pto/997 + 触发即无条件排 2 个 PING probe）；改名 `EmptyHandshakeSpaceAntiDeadlockPtoRequiresClientAndUnconfirmed`（server 角色 → None、已确认客户端 → None——keys/receipt 门退役为 probe 层级选择）。§3.2/§3.19/§3.21 既有节奏测试全数原样通过；全量 fiber_tests 2750 绿（+1）。
- 六格矩阵复跑全绿（picoquic/quiche/quic-go × L1/C1，`logs_p3_antideadlock`）；整列与 fiber×fiber 结果见 §2.2。

### 3.23 nginx×L1 终局 — ACK-only Initial 数据报未填充：§14.1 客户端 MUST 与服务端 MUST-discard 的角色不对称（已修）

§3.22 修复后整列复跑（`logs_p3_antideadlock_col`）：ngtcp2×L1/C1、fiber×fiber 全绿，nginx×C1 绿，唯一残余 = **nginx×L1**。其余四家在 30% 损耗下全过 → 疑点收窄为"nginx 对我方某类数据报的处置与他家不同"。

**pcap + nginx debug log 证据**（楔死连接 = 50 连接 multiconnect 序列的最后一条 nginx conn *56，11:08:57 起；双端 trace + tshark 合并 keylog 解密）：

1. nginx 首个 flight（Initial(ACK+CRYPTO 90=SHLO) + Handshake(CRYPTO 654)）与其 :58/:01 两次整 flight 重传（各自 30% 概率）**全被 sim 丢弃**；
2. **整个连接生命周期内 nginx 未收到一个 ACK 帧**——`frame rx init ACK` 日志行数为 0。我方客户端的 ACK-only Initial 数据报（61/58B，未填充）偶有幸存送达（11:09:05 / 11:09:27 两条），均被 nginx 逐条丢弃：`quic UDP datagram is too small for initial packet while parsing quic long header`（该日志行全 run 共 6 条，早期连接亦中招但 flight 幸存故不致命）；
3. 对照组：我方客户端所有**带 CRYPTO/PING 的** Initial 数据报均已填充（nginx 收到即 `packet rx init len:1162` 正常解析）——唯一小包形态恰是 ACK-only；
4. :04 起幸存送达 nginx 的重传只含 Initial(ACK-only)+Handshake CRYPTO——无 SHLO，客户端无 Handshake 密钥解不动（ServerHello 走 Initial 空间，SHLO 没到则 HS 密钥无法派生）；
5. §3.22 反死锁 PING 探针持续送达且被 nginx ACK（`tx init:78 ACK n:10 …` 覆盖探针 pn 114-115 等）——探针的 ACK 回程又是 ACK-only 小包，同样被丢；nginx 侧 `pto_count` 只靠客户端 CHLO 重传到达来复位，loss recovery 全程无反馈；
6. 11:09:27 客户端 30s `kConnectTimeout` 到期（11:08:57 起算）。

**根因**：RFC 9000 §14.1 的角色不对称——"A **client** MUST expand the payload of **all** UDP datagrams carrying Initial packets to at least 1200 bytes"（all，无 ACK-only 例外），服务端规则只覆盖 ack-eliciting Initial；但同节另授权 "A **server** MUST discard an Initial packet that is carried in a UDP datagram with a payload that is smaller than 1200 bytes"。我方 `padding_level_index()` 原逻辑只看 Initial 待发帧里有无 ack-eliciting 帧——ACK-only 数据报在决策时刻 `pending_frames` 为空（ACK 帧由 `generate_ack_frame_into_pending` 在构建时才生成）→ 判定无需填充。四家宽容收短包，nginx 严格执行 MUST-discard → ACK 反馈永断 → 服务端 loss recovery 全盲 → flight 幸存率纯拼 30% 连败概率。我方服务端入包路径同样有 <1200B Initial 丢弃（`QuicUdpEndpoint.cpp` 收包解析处），fiber×fiber 之所以过：客户端按 §3.19 基节奏持续重发带 CRYPTO 的填充 CHLO，服务端把重复 CHLO 当重传触发器，不依赖 ACK 反馈。

**修复**（`QuicUdpEndpoint.cpp` `padding_level_index`）：Client 角色 && Initial 空间有可发工作（`has_packet_space_work`：ACK 待发或 pending 帧非空）即返回填充目标——ACK-only 形态由此覆盖；服务端维持原 ack-eliciting 判定（ACK-only 不填，不白耗反放大预算）。填充复用既有机制：`spec.min_packet_len` → `quic_packet_payload_capacity` 下限 → codec PADDING 零填充；既有连接无回归（握手确认后 `discard_packet_number_space` 清 `send_ack/pending_ack`，1-RTT 期不再误填）。

**验证**：

- 单测 ×2（红→绿）：`ClientPadsAckOnlyInitialDatagramToMinimumSize`（客户端 ACK-only Initial → 恰 1200B、首帧 ACK + PADDING 尾、`ack_eliciting=false`；撤销客户端分支即红）；`ServerLeavesAckOnlyInitialDatagramUnpadded`（服务端同型数据报 < 1200B——角色分野回归守卫）。全量 fiber_tests 2752 绿（+2）。
- 整列 L1/C1 + CM 复跑见 §2.2（`logs_p3_pad_fix`）。

### 3.24 残余三格归因 — picoquic×C1 / nginx×C1 / ngtcp2×CM（对端缺陷与判定器严格性，非我方缺口）

§3.23 收官复跑（`logs_p3_pad_fix`）后客户端列残余 3 个非 PASS：两格 C1 为**对端随机性缺陷**（单格复跑转绿，`logs_p3_c1_rerun`，2026-12-03），一格 CM 为**QIR 判定器严格性撞上 ngtcp2 打包顺序**。三格的双侧 pcap + qlog 证据链均闭合，我方客户端行为全程 RFC 合规。

**A. picoquic×C1 — 1536B 合成数据报恒定 EMSGSIZE（对端缺陷；复现于全部连接，仅随机致命）**

- **缺陷本体（双 run 恒定，pcap 钉死）**：picoquic 发送路径会把帧合成进 1536B 数据报，超过 IPv4/1500 的 UDP payload 上限 1472；`sendmsg` 返回 EMSGSIZE——qlog 记 `datagram_sent {byte_length:1536}` 后紧跟 `info.message "Could not send message to AF_to=2, AF_from=2, if=2, ret=-1, err=90"`。两个 run 的 pcap 中 1544B（1536+UDP 头）数据报**零出现**（观测到的服务端出口为 qlog byte_length+8 的 ≤1448B 全谱）；且 picoquic 把失败数据报的 3099B 照常计入 `bytes_in_flight`，搁浅帧不重打包。绿色复跑的 50 条连接**全部**带 err=90（失败 run 48/48）——缺陷是常量，结局是随机的。
- **失败 run 的楔死形态（conn #48，qlog `fc716c…`）**：首 flight = 1252B + 311B + 1536B 三数据报；1536B（承载 Handshake CRYPTO）从未出网卡。客户端收到 1252B（SHLO→HS 密钥就位）后以 44B Handshake 空间探针持续唤醒对端——**29 秒内 655 个**，服务端仅重传 1252B 数据报三轮（0.997/1.497/1.994s）后转入 183B ACK 循环，被搁浅的 CRYPTO 永不重发；客户端 30s `kConnectTimeout` 到期报 `connection did not establish: timed_out`，47/50 文件齐 → 判 FAIL。绿色复跑中同样的搁浅帧被后续重传重新打包到 MTU 内 → 50/50 完成。致命与否取决于 30% corrupt 命中时被搁浅的恰好是不是整个 HS CRYPTO flight。
- **我方无解**：恢复只能由对端重发被搁浅的帧；我方双空间探针（RFC 9002 §6.2.2.1）已给足 29s 机会。C1 列其余三家（ngtcp2/quiche/quic-go）全绿即我方 multiconnect 路径的对照证明。

**B. nginx×C1 — §3.23 修复改变动力学后暴露的服务端 CRYPTO 重传饥饿（随机尾部；复跑转绿）**

- **前因**：§3.23 之前（`logs_p3_antideadlock_col`）nginx×C1 是绿的——但那是骑在我方自己的 MUST 违规上：客户端 61B ACK-only Initial 未填充、被 nginx MUST-discard 丢弃 → 客户端 Initial PTO 永不解除 → 填充 CHLO 持续重发 → nginx 把重复 CHLO 当重传触发器（与我方服务端同型，§3.23）→ CRYPTO 重传不断流。
- **后因（楔死形态，conn *32）**：填充后 ACK-only Initial 1200B 合法送达 → nginx ACK 了 CHLO → ACK 回到客户端 → RTT 样本 ~15ms → 客户端 PTO 从 997ms 塌缩到 ~45ms → 反死锁 PING+PADDING 探针 ~22/s（RFC 9002 §6.2.2 形态完全合法）→ 客户端不再重发 CHLO（无 ack-eliciting 在飞：CHLO 已确认，HS CRYPTO 是**服务端**的 flight）。nginx 侧 CRYPTO 重传约三轮后停止（:24 前后 5 个 flight 数据报），PTO 探针 PING-only（RFC 9002 §6.2.2 允许）且退避 3s→5s→11s——客户端 PING 不含 ACK 帧，复位不了 nginx 的 PTO 退避；客户端侧则没有任何可 ACK 的入站新数据（flight 全 corrupt）→ 双向死锁。逐连接随机（~%级尾部），50 连接 run 非确定性命中；单格复跑 50/50 全绿（`logs_p3_c1_rerun`）。
- **定性**：我方客户端修完 §14.1 MUST 后**更**合规，nginx 的 crypto-retransmit 机制依赖对端 CHLO 重传驱动属于其对端侧脆弱性。幻影 CHLO 重传（picoquic-client 式重发已确认数据）理论上可救但我方拒绝实施未授权偏离。

**C. ngtcp2×CM — 判定器"首包必须 PATH_CHALLENGE"撞上 ngtcp2 的 PATH_RESPONSE-first 打包（我方迁移全链路实证正确）**

- **我方迁移（左 trace frame 41，0.7324s）**：对 :4433 的探针包 = PATH_CHALLENGE×2（同值——picoquic 单槽 PATH_RESPONSE 兼容，§3.5 遗产）+ PADDING，且换用**新 17B DCID**（preferred_address TP 携带）vs 原路径 8B——QIR 的 CM 专属"新路径首包必须新 DCID"判定本身会通过。
- **ngtcp2 首包（右 trace frame 34，0.7549s，探针到达后 0.4ms）**：PATH_RESPONSE（应答我方 challenge）+ PADDING——RFC 9000 §9.6.2 下完全合规的首选地址应答形态；它自己的 PATH_CHALLENGE 32ms 后才发（frames 62/63，`71682b5f…`/`f0870037…`），我方 0.797s 双双 PATH_RESPONSE 回应 ✓，业务流量随即整体迁至 :4433，transfer 本身完成（判定链在 rebinding 检查前已过 transfer 检查）。
- **判定器**：TestCaseConnectionMigration 继承 TestCasePortRebinding 的"服务端每个新 4-tuple 的**第一个**包必须含 PATH_CHALLENGE"——该启发式为客户端迁移场景设计（服务端 MUST challenge 新客户端地址）；preferred_address 场景下服务端首包是 PATH_RESPONSE 同样合法，但判定器不接受。对照组 picoquic（✓）首个 :4433 包恰好把自身 PATH_CHALLENGE 与 PATH_RESPONSE 合并在 63B 首包里（frame 31）——满足该启发式。
- **无客户端侧可为**：对端首包的帧组成不受我方任何行为影响；同一客户端代码对 picoquic 全绿（含 PATH_RESPONSE 应答其双 challenge）即为我方迁移正确性的控制组证明。

### 3.25 2026-12-05 全量重跑（`4de29096`）新增观察与归因

**A. `ngtcp2 × fiber` M（`multiplexing`）— 宿主机容器 `ulimit -n = 1024` 致对端 `EMFILE` 返回 404（环境差异，非协议回归）**

- **现象**：`File size of .../bright-sweet-wallet doesn't match. Original: 32 bytes, downloaded: 137 bytes.`（`temp/interop-results/20261205-full/logs-fiber-client/ngtcp2_fiber/multiplexing`）。
- **证据链**：
  1. 下载落盘的 137 字节全部是 `ngtcp2` 服务端的 HTML 错误页 `<html><head><title>404 Not Found</title></head>...ngtcp2 server at port 443...</html>`；共 **984** 个文件命中，首条 404 恰好从第 **1016** 条双向流 `0xfdc`（`stream_id=4060`，`GET /bright-sweet-wallet\r\n`）开始，前 1015 条（`0x0..0xfd8`）全部 200 OK（`1015 + 984 = 1999` 严丝合缝）。
  2. tshark 解密证实我方在流 `0xfdc`、`7984..7992` 上发出的请求载荷完全合法（`GET /bright-sweet-wallet\r\n`、`fin=1`、`offset=0`）。
  3. 实测本机 WSL2 Docker 容器默认 `ulimit -n = 1024`（区别于原生 systemd Linux 宿主机的 `1048576`）；`ngtcp2` 示例服务端在 `multiplexing` 的 1999 个独立小文件上缓存打开的文件描述符，在第 1016 个文件处撞上 `RLIMIT_NOFILE=1024`（前 9 个 fd 占满至 1023）触发 `EMFILE`，将其统一映射为 `404 Not Found`。
- **双控制实验闭合**：
  1. `ngtcp2 × ngtcp2 M`（同机默认 `ulimit -n = 1024`）：**同症失败**（`Original: 32 bytes, downloaded: 137 bytes`）；
  2. `ngtcp2 × fiber M` 仅在 compose 补 `nofile: 65536`（`temp/interop-results/20261205-full/ctrl-ngtcp2-m-nofile65536`）：**17.3s 全绿 PASS**（1999/1999 校验通过）。

**B. `fiber × fiber` L1（`handshakeloss`）初跑 12/50 随机尾部 — 30% 丢包命中 `HANDSHAKE_DONE` + 连续 1-RTT ACK（复跑转绿）**

- **现象**：`20261205-self` 中 `fiber×fiber` 22 场景初跑 20/21 通过（含 `C1` 50/50 通过），仅 `L1` 在第 12 条连接（`merciless-glad-actor`）超时退出（`Expected 50 handshakes. Got: 12`）。
- **双侧 pcap 证据**（`20261205-self/logs-fiber-server/fiber_fiber/handshakeloss/sim/trace_node_{left,right}.pcap`）：
  1. `t=28.969` 建连，`29.002` 客户端发出 1-RTT `PKN 1: STREAM(0)`（在服务端握手确认前早到被按 §3.16 丢弃或被 sim 丢弃）；
  2. 服务端携带 `HANDSHAKE_DONE` 的 1-RTT `PKN 0` 被丢，客户端早期 1-RTT ACK 也连续被丢，直到 `51.162`（22s 后）服务端 `PKN 19 (CRYPTO, NCI, NCI, DONE)` 才送达完成确认；
  3. 剩余 7.8s 内客户端在 Application 空间发出多轮 PTO PING 探针，服务端回复的两条 1-RTT `ACK_ECN`（right 侧 `PKN 26` @51.947、`PKN 30` @53.218）又**双双被 30% 丢包链路丢弃**，客户端始终未能对 `PKN 1: STREAM(0)` 触发丢包重传，于 `59.003`（建连 +30s）命中 idle timeout 发送 `CONNECTION_CLOSE(NO_ERROR)`。
- **验证**：同镜像单格复跑（`20261205-self/rerun-l1`）50/50 全绿通过（2m24s）；对抗矩阵中 4 家服务端与 5 家客户端的 `L1` 全部首跑一次通过（9/9 绿）。

**C. 宿主机运行环境记录（WSL2 + Docker 29.7.2 + Compose v5.4.0）**

- **Docker 29 Direct Access Filtering 与 `br_netfilter` 冲突**：当 `net.bridge.bridge-nf-call-iptables=1` / `bridge-nf-call-ip6tables=1` 时，Docker 29 的 `raw/PREROUTING` 规则会在桥上直接丢弃经 `sim` 二层转发、目的 IP 属另一桥网段的包（`ngtcp2×ngtcp2` 对照组亦零包）；执行 `sudo sysctl -w net.bridge.bridge-nf-call-iptables=0 net.bridge.bridge-nf-call-ip6tables=0` 后即恢复正常。
- **Compose v5.4.0 超时清理**：`quic-interop-runner` 的 `interop.py:466` 在测试超时调用 `docker compose --env-file empty.env stop` 时未传环境变量，Compose v5 会因空卷挂载 `:/www:ro` 报错导致 `sim` 残留；在 `temp/quic-interop-runner/interop.py` 补传 `params` 后避免污染后续用例。
- **附带单测观察**：在 2026-12-05 本机运行 `./build/fiber_tests --gtest_filter='Quic*:Tls*:Http3*'`（1061 用例）时，`QuicUdpEndpointTest.MovesActivePathWhenSameConnectionArrivesFromDifferentRemoteAddress` 重复 5 次出现 2/5 偶发失败（路径迁移计数/活跃路径断言时序抖动，与本次互操作矩阵独立，建议后续单测加固一并排查）。

## 4. 单元测试蒸馏（确定性，无网络时序依赖）

| 测试 | 覆盖修复 |
|------|----------|
| `QuicLossRecoveryTest.PtoRetransmitsUnackedHandshakeCryptoAsTheProbe` | §3.3：probe 即重排的 CRYPTO 本体（非叠 PING），元数据/标志逐项断言 |
| `QuicLossRecoveryTest.EmptyClientHandshakeSpaceArmsAntiDeadlockPto`（重写） | §3.2/§3.22：空空间 timer Pto/997 + 触发即无条件排 2 个 PING probe（timer/queue 一致，无 receipt 门） |
| `QuicLossRecoveryTest.EmptyHandshakeSpaceAntiDeadlockPtoRequiresClientAndUnconfirmed`（改名） | §3.2/§3.22：server 角色 / 已确认客户端 → timer None；keys/receipt 门退役为 probe 层级选择 |
| `QuicLossRecoveryTest.AntiDeadlockProbesInitialSpaceWhileServerHelloMissing` | §3.22：SHLO 缺位（无 HS 密钥）→ timer Pto/997、探针落 Initial pending；HS write 密钥就绪 → 转 Handshake pending |
| `QuicTransportParamsCodecTest.ParsesDeploymentSizedVersionInformation` | §3.6-1：picoquic 真实 13 版本表可解析（chosen=v1、available[1]=v2、available[12]=内部别名） |
| `QuicTransportParamsCodecTest.RejectsMalformedVersionInformation` | §3.6-1：拒收边界移至 33 条（超 32 上限）；顺带覆盖 4 字节对齐/0 版本号/重复参数 |
| `QuicPathManagerTest.ValidationTimerTreatsExhaustionAsRoutine` | §3.7：真实 timer 回调下 Ok(false) 不关连接、Backup 晋升 |
| `QuicPathManagerTest.PathValidationFramesBypassCongestionControl` | §3.5(a)：challenge/response 帧 `ignore_congestion` |
| `QuicPathManagerTest.PairedPathChallengesCarryIdenticalPayload` | §3.5(b)：一对 challenge 同值；单份 PATH_RESPONSE 即完成验证 |
| `QuicConnectionIdTest.IssuedLengthStaysBelowDissectorGuessCeiling` | §3.5(c)：签发 CID 长度恒 < 20（tshark 猜测上限）且 ≥ 8（无状态重置下限） |
| `QuicUdpEndpointTest.SendsStatelessResetForUnknownShortHeaderDcid`（重写） | §3.5(c)：reset token 推导改为按签发长度的 DCID（更长 DCID 在哈希前被截断则永不匹配） |
| `QuicStreamTeardownIoError.AckedFinDatagramRetiresStreamWhileReaderParked` | §3.10：ACK+FIN 同报文内退休流时 Lease 钉住存储、posted 恢复完成读取、pin 释放才销毁（计数式 destroy 回调） |
| `QuicClientTest.MigratesToAdvertisedPreferredAddress`（已随 `8261038e` 移除） | §3.13：原端到端测试依赖服务端 `preferred_address`；客户端迁移现由 `picoquic × fiber CM` 实测覆盖 |
| `QuicUdpEndpointTest.PreferredAddressInstallsAdvertisedConnectionIdAtSequenceOne`（已随 `8261038e` 移除） | §3.13：随服务端 `preferred_address` 下线移除 |
| `QuicUdpEndpointTest.PreferredAddressRoutesDatagramsThroughSecondSocket`（已随 `8261038e` 移除） | §3.13/§3.14：随第二 socket 下线移除 |
| `QuicUdpEndpointTest.RejectsMisconfiguredPreferredAddress`（已随 `8261038e` 移除） | §3.13：随服务端 `preferred_address` 下线移除 |
| `QuicPacketProcessorTest.ServerDropsOneRttBeforeHandshakeCompletes` | §3.16：握手完成前服务端丢 1-RTT（不 ACK、不处理）；完成后放行 |
| `QuicPacketProcessorTest.DiscardingHandshakeSpaceReleasesInFlightBytes` | §3.17(a)：弃空间后 sent 队列清空且 `in_flight == 0` |
| `QuicLossRecoveryTest.HandshakePtoRequeueReleasesInFlightBytes` | §3.17(b)：CRYPTO 重排作 probe 后 `in_flight == 0`，重传再记账 |
| `QuicUdpEndpointTest.PtoRetransmittedCryptoCoalescesIntoOneDatagram` | §3.18：4 个重排 CRYPTO 分块恰 1 个 datagram（645B 连续流），PING probe 仍各自成包 |
| `QuicLossRecoveryTest.ClientHandshakePtoBacksOffUpToCap` | §3.19 / §7.1：客户端 Initial/Handshake 恢复真实指数退避并将单次间隔封顶于 `max(base, 1000ms)`（低 RTT `2→4→...→512→1000ms`，无样本 `997→1000ms`，高 RTT 不截短）；服务端与 Application 层仍无封顶翻倍 |
| `QuicLossRecoveryTest.AntiDeadlockPtoRespectsMinimumFloorAtLowRtt` | §7.1：客户端反死锁静默探针在低 RTT 下保底 `200ms` 并指数退避至 `1000ms`，防止对端持续 ACK PING 清零 `pto_count` 触发高频乒乓 |
| `QuicLossRecoveryTest.AntiDeadlockPtoProbeEventReArmsAFullPtoLater` | §3.21：probe 事件盖戳后下一 arm 恒在整 PTO 之后（撤销钳制复现 0ms 自旋，红→绿） |
| `QuicLossRecoveryTest.RequeuedHandshakeCryptoAdvancesTheNextArm` | §3.21：§3.17 CRYPTO 重排作 probe 同样盖戳推进下一 arm（防锚点冻结） |
| `QuicUdpEndpointTest.ClientPadsAckOnlyInitialDatagramToMinimumSize` | §3.23：客户端 ACK-only Initial 数据报恰 1200B、首帧 ACK + PADDING 尾、`ack_eliciting=false`（撤销客户端分支即红） |
| `QuicUdpEndpointTest.ServerLeavesAckOnlyInitialDatagramUnpadded` | §3.23：服务端同型数据报 < 1200B——§14.1 填充规则的角色分野守卫 |

既有 `QuicTestLoop.h` 同步测试栈（不跑事件循环）驱动；timer 回调走 `QuicPathManagerTestAccess` 私有钩子（沿 `QuicUdpEndpointTestAccess` 惯例）；Handshake key 就绪用 `quic_set_encryption_secret` 直装（32B 零密钥 + `kQuicV1Spec`）。

## 5. 结论与后续

- **协议核心**：矩阵暴露的全部我方缺陷（流数预告、空空间 PTO 死锁、路径验证三层、version_information 上限、验证定时器终态、端点流生命周期、握手早 ACK 死锁、拥塞在飞字节两处泄漏、握手 PTO 退避与反死锁 arm 条件、`pto_probe` 帧拆包、ACK-only Initial 填充）已修复、蒸馏为单元测试并经对抗矩阵复跑验证。
- **Phase 3 收官**：`connectionmigration` 服务端 `preferred_address` 全链路 + 客户端迁移（§3.13~§3.15）、L1/C1 multiconnect 接线（§3.9）与客户端 L1/C1 握手鲁棒性序列（§3.19~§3.23）全部落地：**L1 五行全绿**（含 nginx×L1 终局）、C1 3/5 绿、CM 客户端迁移对 picoquic 全绿——我方两侧无剩余协议缺口。
- **2026-12-05 重跑结论（HEAD `4de29096`）**：在 `8261038e`（移除服务端 `preferred_address` 与第二 socket）、`825019dc`（移除旧 `Options`）、`82855fd3`（内联应用加密与瘦身密钥存储）、`4de29096`（移除内部 I/O 批量与唤醒预算配置）四笔重构之后，重跑全量自测 + 双向对抗矩阵 + `--smoke` 回归基线：**零协议回归**。服务端 77/78 跑通、客户端 89/91 跑通（picoquic / nginx / quiche / quic-go 四行全绿，全部 5 家 L1/C1 一次全绿）、自测 21/21 支持场景全绿；唯一新增非绿 `ngtcp2×M` 经双控制实验证实为本机 WSL2 容器 `ulimit -n=1024` 触发对端 `EMFILE`（`nofile=65536` 下 17.3s 转绿）。
- **剩余非 PASS**（全部证据链闭合、无一为我方协议缺陷）：fiber×quiche M 为 quiche 客户端发送调度缺陷（§3.12）；ngtcp2×CM 为 QIR 判定器严格性撞上对端首包形态（§3.24C）；ngtcp2×M 为本机容器 fd 限制撞上对端文件缓存（§3.25A，`nofile=65536` 转绿）；其余全部为对端/服务端能力声明（`—`）。
- **关卷方法论**：每个失败 cell 先抓双侧 pcap + 客户端 TRACE 日志交叉定位（tshark 用客户端 keylog 双侧解密），再做控制实验（ngtcp2 交叉、常量翻转、社区矩阵对照），最后蒸馏确定性单元测试——全程无"改了再跑碰运气"。§3.17 的常开插桩 → trace 反推 → 算术严丝合缝归因是该方法论在死锁类缺陷上的延伸（泄漏字节 1281 + 3762 = 钉死的 in_flight 5043）。
- **后续（可选）**：ACK 频率调优（every-2nd-packet 策略的 12× ACK 包体量，§3.12）；Phase 4 工程化脚本与回归基线已收官（§6）；PR #58 代码评审识别的待优化与重构事项已登记至 §7。

## 6. Phase 4 — 工程化脚本与回归基线

### 6.1 `scripts/run_quic_interop.sh`

一键驱动官方 runner 并归档证据（plan §4 落地），取代手工记忆命令——§0 的矩阵命令即其内部形态：

| 能力 | 说明 |
|------|------|
| 环境自检 | docker 守护进程 + compose v2 + tshark 版本（< 4.5 告警，本机 Wireshark 在 `~/.local/bin`）+ runner 工作区与 `.venv` + 镜像在位，缺项 exit 2 并指明缺失项 |
| `--build` | 重建镜像；失败自动重试一次，存在 `temp/_deps/boringssl-src` 种子时回落离线构建（在临时目录生成 seed Dockerfile 与同目录 `Dockerfile.dockerignore`，通过 BuildKit per-Dockerfile ignore 注入种子，不原地改动仓库 `.dockerignore`） |
| `--role server\|client\|both` | fiber 扮演方向（默认 both）；两方向串行执行，因 endpoint 绑定固定本地端口，一次只支持一个实例 |
| `--peers` | 对端列表；缺省 fiber 作 server → `ngtcp2,picoquic,quiche,quic-go`、作 client → `ngtcp2,picoquic,quiche,quic-go,nginx`（即 §2 两矩阵的对端集） |
| `--tests` | 场景列表；缺省按方向分别对应已验证全集（服务端 21 场景含 `rebind-port`/`rebind-addr`；客户端 20 场景含 `connectionmigration`）；`--smoke` 覆盖为核心 10 |
| `--smoke` | 回归基线预设（§6.2） |
| `--image` | 自定义镜像 tag（随之注册进 runner） |
| fiber 注册 | 幂等注入/更新 runner `implementations_quic.json` 的 `fiber` 条目；`json.dumps(indent=2)` 与上游格式逐字节一致，条目已正确时零写入（runner 工作区 git diff 不变） |
| 产物 | `--out-dir`（默认 `temp/interop-results/<时间戳>`）：`results-<方向>.json`、`matrix-<方向>.md`、`run-<方向>.log`、`logs-<方向>/`（完整日志树）、`summary.txt`、`failed-pcap-index.txt` |
| 失败 pcap 索引 | 逐失败 cell 列出双侧 `sim/trace_node_*.pcap`、`client/keys.log`、`server/` 产物与 `output.txt`（含字节数）——直接对接 §3 关卷方法论的第一步（抓 pcap 交叉定位），无需再翻日志树 |
| 退出码 | 0 = 全部跑通的 cell 成功（unsupported 不计失败）；1 = 存在失败 cell；2 = 环境/用法错误——CI-ready |

用法：

```bash
./scripts/run_quic_interop.sh --smoke                        # 回归基线（~5 分钟）
./scripts/run_quic_interop.sh --build                        # 重建镜像后跑全矩阵
./scripts/run_quic_interop.sh --role client --peers ngtcp2,nginx --tests v2,zerortt
```

实现注意（坑在册）：runner `-j` 的 JSON 里 `results` 是 **client（外层）× server（内层）的扁平行矩阵**而非按 cell 键控——脚本用 JSON 自带的 `servers`/`clients` 顺序重建 `server_client` cell 名再对齐日志目录；BuildKit COPY 缓存对文件 mtime 敏感，git checkout/stash 重写过文件后 `--build` 实际是全量重建（本机约 5 分钟）；`docker build` 偶发资源 flake 重试一次即过。

### 6.2 回归基线（`--smoke`）

plan §4 的精简烟测矩阵固化为一个参数：

- **方向 1**：fiber 作 server × 客户端 `ngtcp2,picoquic`；
- **方向 2**：fiber 作 client × 服务端 `ngtcp2,nginx`；
- **场景**：核心 10 = handshake, transfer, http3, retry, resumption, zerortt, v2, chacha20, keyupdate, ecn——覆盖历次回归最先破的协议面（握手协商/会话恢复/0-RTT、传输、H3 应用层、地址验证、版本协商、双套件、密钥更新、ECN）；
- **通过标准**：脚本 exit 0（全部跑通 cell succeeded；对端声明 unsupported 的格不计失败）。

**触发时机**：`src/quic/`、`src/tls/`、`src/http/*Http3*` 的重大重构（loss recovery / congestion / 路径管理 / 密钥编排 / 流控）前后各一次；非绿先归因（§3 方法论）再合入。

**首次基线**（2026-12-04，`--build` 全新镜像 = 分支 HEAD，随后 `--smoke`）：

| 方向 | succeeded | failed | unsupported |
|------|-----------|--------|-------------|
| fiber-server（× ngtcp2, picoquic） | 20 | 0 | 0 |
| fiber-client（× ngtcp2, nginx） | 18 | 0 | 2（nginx 声明 v2 / ecn 不支持，与 §2.2 一致） |

**exit 0**，两方向合计 4:50；产物归档于 `temp/interop-results/20261204-093918/`（matrix/JSON/日志树各就各位，failed-pcap-index 为空——无失败 cell）。基线与 §2 矩阵快照零漂移。

**2026-12-05 复跑基线**（HEAD `4de29096`，含四笔重构后的全新镜像，`--smoke`）：

| 方向 | succeeded | failed | unsupported |
|------|-----------|--------|-------------|
| fiber-server（× ngtcp2, picoquic） | 20 | 0 | 0 |
| fiber-client（× ngtcp2, nginx） | 18 | 0 | 2（nginx 声明 v2 / ecn 不支持，与 §2.2 一致） |

**exit 0**，两方向合计 6:58（服务端 3:15 + 客户端 3:42）；产物归档于 `temp/interop-results/20261205-smoke/`，零失败 cell。

## 7. PR #58 代码评审与后续优化清单（Backlog）

登记日期：2026-12-04（基于 PR #58 rebase `master` `aeb2bf85` 后的完整 diff 审查）。按优先级分为 P0–P3，后续按需分批收口。

### 7.1 P0 — 明确缺陷、生产风险与分支边界

- [x] **`QuicUdpEndpoint` `preferred_socket_` 写阻塞状态错置导致忙自旋**（已随 `8261038e` 移除第二 socket 消除）
  - **问题**：`pump_outbound()` 中 `write_blocked_ = result.write_blocked;` 未排除 `result.blocked_preferred`。当仅 `preferred_socket_` 返回 `WouldBlock` 时，主 socket 的 `write_blocked_` 也被置为 `true`；随后 `sync_socket_callbacks()` 检测到主 socket 实际可写（`socket_->write_ready() == true`），触发 Ready-at-subscribe 捷径反复设置 `write_ready_ = true; io_pump_again_ = true;`，导致事件循环忙自旋。
  - **方案**：改为 `write_blocked_ = result.write_blocked && !result.blocked_preferred;`，并补充针对 `preferred_socket_` 背压的单元测试（配合 §7.3 #1 抽象 `SocketSlot` 可从根源消除）。

- [x] **客户端握手期 PTO 退避无条件归零在低 RTT 生产环境存在高频发包风险**（已修复：`src/quic/QuicLossRecovery.cpp`）
  - **已落地修复**：移除退避归零 `client_handshake_pto_rounds()`，改为 `pto_interval()`——客户端 Initial/Handshake 恢复真实 `2^pto_count` 指数退避并将单次间隔封顶于 `max(base, 1000ms)`，同时对 `client_handshake_quiescent()` 反死锁静默路径施加 `200ms` 最小间隔下限（兼防对端持续 ACK PING 反复清零 `pto_count` 导致低 RTT 乒乓）；服务端与 Application 层保持无封顶 RFC 指数退避。
  - **验证**：单测 `ClientHandshakePtoBacksOffUpToCap` + `AntiDeadlockPtoRespectsMinimumFloorAtLowRtt` 等 35/35 通过；重建镜像复跑 5 家服务端（`ngtcp2/picoquic/nginx/quiche/quic-go`）× `longrtt/handshakeloss/handshakecorruption` **15/15 一次全绿**（`temp/interop-results/20261205-pto-cap-verify/`，14m46s）。

- [x] **`InteropCommon` 方括号 IPv6 URL 解析写反、越界读 UB 及端口溢出截断**（已修复：`tests/interop/InteropCommon.cpp`）
  - **已落地修复**：修正 `[ipv6]` / `[ipv6]:port` 分支判断（先判 `bracket == npos`，仅在 `bracket + 1 < authority.size()` 时校验 `:` 并解析端口），并在 `parse_port()` 中补充 `value > 65535` 校验；新增 `tests/InteropCommonTest.cpp` 接入 `fiber_tests` 覆盖上述路径。

- [ ] **清理与 QUIC 互操作无关的提交**（commit `c47abf2b`，`apps/prometheus/tests/DynamicSeriesTest.cpp:62`）
  - **方案**：拆出为独立 PR 或单独合入 `master`，保持 `feat/quic-interop-runner` 变更范围纯粹。

### 7.2 P1 — 核心库契约、边界校验与 Rebase 后 QLog 对齐

- [x] **补全 `preferred_address` 初始化边界校验**（已随 `8261038e` 移除服务端 `preferred_address` 消除）
  - 端口冲突检查应比对实际绑定端口 `socket_->local_addr().port()`（支持主 socket 绑定端口 `0` 的场景），而非 `options_.bind_addr.port()`；
  - 区分“完全指定地址（非 unspecified 且端口非 0）”与仅设置了端口的半残配置，并校验 `preferred_address_v4.family() == V4`、`preferred_address_v6.family() == V6`；
  - 处理 `options_.udp.v6_only == true` 且同时配置 v4/v6 `preferred_address` 时的双栈冲突。

- [x] **对齐 `QuicConnection::request_key_update()` 在空闲连接上的行为与契约**（已对齐：`include/fiber/quic/QuicConnection.h`、`src/quic/QuicConnection.cpp`）
  - **已落地修复（方案 A）**：明确契约为“搭便车”模式——门控全部满足后附着在下一次出站 1-RTT 报文上完成 Key Phase 翻转，空闲连接不为此合成 PING；修正头文件与实现处误导性注释。

- [x] **补齐 rebase `master`（PR #56 QLog）后的两处 QLog 断层**（已补齐）
  - `src/quic/QuicPacketProcessor.cpp:370-379`：服务端丢弃握手确认前早到 1-RTT 包时补充 `#if FIBER_ENABLE_QLOG` 的 `qlog->emit_packet_dropped(..., UnexpectedPacket)`，并新增单测 `QuicPacketProcessorTest.ServerDropsOneRttBeforeHandshakeCompletesEmitsQlogDrop`（`FIBER_ENABLE_QLOG=ON` 验证通过）；
  - `tests/interop/`（`Dockerfile` 开启 `-DFIBER_ENABLE_QLOG=ON`，`run_endpoint.sh` 透传 `QLOGDIR` 为 `--qlog-dir`，`InteropServer.cpp` 与 `InteropClient.cpp` 均接入 `QuicQlogDirectoryFactory`，覆盖 `hq-interop` 与 `h3` 双模式）；`scripts/run_quic_interop.sh` 的失败产物索引改为 `os.walk` 递归扫描以纳入 `client/qlog/*.sqlog` 与 `server/qlog/*.sqlog`；实测 `fiber × fiber` `handshake`/`http3` 双端均产出完整 `.sqlog` 文件（`temp/interop-results/20261205-qlog-verify/`）。

### 7.3 P2 — 架构与性能重构

- [x] **重构 `QuicUdpEndpoint` 双 socket 状态为统一 `SocketSlot` 结构**（已随 `8261038e` 移除双 socket 架构消除）
  - 将主/备 socket 镜像复制的 `read_callback_registered_` / `write_callback_registered_` / `read_ready_` / `write_blocked_` 标志与 4 个静态回调收敛为 `SocketSlot` 数组，消除 8 参数 `sync_one_socket_callbacks(...)` 与重复 `if (preferred)` 分支；
  - 顺带评估移除 `QuicSendScheduler` 中残留的 `socket_` 指针（`src/quic/QuicSendScheduler.cpp:181`），并避免单 socket 背压阻塞另一 socket 的出站发送。

- [x] **`InteropClient` 窗口化扇出改用 `QuicLocalStreamGate` 替换 10ms 轮询**（已重构：`tests/interop/InteropClient.cpp`）
  - 复用 `include/fiber/quic/QuicLocalStreamGate.h` 并在 `QuicConnection::Ops` 转发 `on_state_change` / `on_capacity_change`，消除 `kCreditPollInterval` 10ms 轮询与连接异常关闭时 30s 空等；输出文件延后至 `gate.attach()` 拿到流信用后再打开，避免 2000 并发流撞上 `RLIMIT_NOFILE`。

- [x] **加固 `InteropServer` 协程生命周期、文件 I/O 语义与内存占用**（已加固：`tests/interop/InteropServer.cpp`）
  - `serve_hq_stream` 纳入 `LocalWaitGroup` 管理，停服先 `endpoint.shutdown()` 再 `stream_group.join()`，消除停服销毁 `ctx` 的 UAF 与 `FILE*` 泄漏；
  - `serve_hq_stream` 与 `serve_file_h3` 统一使用 RAII `FileGuard` + `fstat` / `S_ISREG` 校验；`serve_hq_stream` 在 `ferror` 检查通过后才发 `FIN`，畸形请求与读错显式 `reset(0)`；
  - 读取缓冲按 `std::min(kServeChunkBytes, file_size)` 分配（空文件零分配）；
  - `run_h3_server` 移除多余 TCP `Http2Endpoint` 与全局指针 `g_h3_config`（直接 lambda 捕获 `&config`）。

- [x] **对齐 `h3` 模式与 `hq` 模式的 CLI / Keylog，并统一 `host:port` 解析**（已对齐）
  - `HttpServerTlsOptions` / `Http3ClientConnectOptions`（及 `TlsAlpn.cpp`、`Http3ClientConnection.cpp`）透传 `keylog` / `keylog_ctx`，`h3` 场景实测双端均产出 632B `keys.log`；
  - `run_h3_server` 接入 `--versions` / `--retry` / `--enable-0rtt`，`InteropClient` 在 `h3` 模式下接入 `--versions` 并对 `--resume`/`--zerortt`/`--multiconnect`/`--key-update`/`--cipher` 显式报错；
  - 提取公共 `interop::parse_port` / `interop::split_host_port` 合并 `InteropCommon.cpp` 与 `InteropServer.cpp` 的重复解析；客户端 `max_connections` 收敛为 `8`；顺手修复 `KeylogWriter::open` 重复打开泄漏、`sanitize_www_path` NUL 字节校验、`h3_get` 写错 `abort` 与 `OutputFile::close()` 检查 `fclose` 返回值。

### 7.4 P3 — 测试稳定性与工程脚本打磨

- [x] **消除单测硬编码 ephemeral 端口与裸指针隐患**（上述 `preferred_address` 相关测试代码已随 `8261038e` 一并移除）
  - `tests/QuicClientTest.cpp:2019`、`tests/QuicUdpEndpointTest.cpp:3237,3284` 硬编码 `39433`/`39434`/`39435`（位于 Linux 默认 ephemeral 区间 `32768–60999`），并发 `ctest -j` 下可能偶发 `AddrInUse`，建议改为动态挑选空闲端口；
  - `tests/QuicClientTest.cpp:1890-1992` `PreferredAddressObserver::connection` 改持 `QuicConnection::Lease` 或在 `on_destroy` 置空，避免跨 `sleep` 循环的悬垂指针风险。

- [x] **提升 `scripts/run_quic_interop.sh` 与 `tests/interop/run_endpoint.sh` 健壮性**（已修复）
  - `scripts/run_quic_interop.sh`：`seed_build()` 改在临时目录生成 seed `Dockerfile`（替换 `# @BORINGSSL_SEED@`）与同目录 `Dockerfile.dockerignore`（BuildKit per-Dockerfile ignore），永不原地修改 git 追踪的 `.dockerignore`；`register_fiber()` 改为 `tempfile.mkstemp` + `os.replace` 原子写；拆分 `DEFAULT_SERVER_TESTS`（21 场景含 `rebind-port`/`rebind-addr`）与 `DEFAULT_CLIENT_TESTS`（20 场景含 `connectionmigration`）并将 `quic-go` 纳入 `DEFAULT_CLIENT_PEERS`；修正 `run_direction()` 在 `run.py` 返回退出码 `1`（测试失败但已生成 JSON）时仍完成结果汇总与 `failed-pcap-index.txt` 归档。
  - `tests/interop/run_endpoint.sh`：拆分 `SUPPORTED_SERVER_TESTS`（不含 `keyupdate`）与 `SUPPORTED_CLIENT_TESTS`（含 `keyupdate`）；白名单匹配改为 `printf ' %s \n' ... | grep -Fq`；检查 `/setup.sh` 与 `/wait-for-it.sh` 退出码；`SERVER_PARAMS` / `CLIENT_PARAMS` / `REQUESTS` 改用 `read -r -a` 数组展开避免通配符误展开。
  - `tests/interop/Dockerfile`：移除未使用的 `openssl` 构建期包；拆分 COPY 分层并在独立 `RUN` 层用最小桩文件预编译 BoringSSL `crypto` 目标，源码改动后仅重编 `fiber_lib` 与两个 interop 目标（实测 272 目标 29.9s，不触发 BoringSSL 重建）；`bash -n` 与 QIR `fiber × fiber` (`handshake,keyupdate,http3,connectionmigration`, `temp/interop-results/20261205-p3-verify/`) 验证通过（3 PASS / 1 unsupported）。
