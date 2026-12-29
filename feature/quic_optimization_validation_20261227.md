# QUIC 优化系列验证报告（2026-12-27）

- 日期：2026-12-27（执行时间 12-27 14:20 至 12-28 00:30）· 分支：`docs/quic-optimization-review`
- 被测代码：`6019970e`（本次拉取 `b7c50f9f..6019970e`，10 个提交）
- 对照基线：`4de29096`——优化系列（`4de29096..6019970e`，89 个提交）中最后一个通过 interop 验证的提交（2026-12-05）
- 环境：KVM 虚机 16 vCPU、kernel 5.15、无 AES-NI；本机 clang 20.1.8 + libc++，interop 镜像 g++ 13（Ubuntu 24.04）+ libstdc++；Docker 28.1.1 / Compose v5.8.1 / tshark 4.7.4

## 0. 结论

优化系列引入了 **3 个行为回归**（1 个协议回归、1 个堆释放后使用、1 个进程 abort）和 **3 个构建 / 静态检查回归**，另有驱动脚本和 runner 各一处工具问题。全部已修复，并随本报告提交为单个提交。

8 个问题里有 3 个来自这次拉取的提交（F2、F4、F5），另外 3 个行为和构建回归（F1、F3 的 abort、F6）来自 12-25 / 12-26 已经在分支上的提交。它们能积累下来，是因为上一次 interop 全量验证停在 12-05 的 `4de29096`，之后到这次拉取之间的 79 个提交没有再过 interop，fuzz harness 也从 12-25 起编不过（F6）。

| # | 问题 | 影响 | 引入提交 | 发现手段 |
|---|---|---|---|---|
| F1 | 服务端把紧跟 client Finished 的 ACK 当成错误，跳过 Initial 空间回收和路径验证 | picoquic 首个 Handshake 包丢失时必现，响应无法送达 | `cac88222`（12-25，拉取前） | interop 矩阵 |
| F2 | 对端发来非法传输参数时读已释放的 TLS 引擎 | 远端可触发；ASan 构建崩溃，常规构建读 2 字节后丢弃 | `f363d338`（**本次拉取**） | fuzzer |
| F3 | STREAM 帧长度在 varint 边界算错，触发 `FIBER_ASSERT` | **进程 abort**，Release 构建同样生效 | 存量算术缺陷；`d7da2807`（12-26，拉取前）起后果变为 abort | fuzzer |
| F4 | libc++ 下编译失败 | 本机标准工具链编不过 | `b396c785`（**本次拉取**） | 本地构建 |
| F5 | clang-tidy 两处 `16U * 1024U` | 零发现门禁失败 | `bd48fed0`（**本次拉取**） | clang-tidy |
| F6 | QUIC 的 6 个 fuzz harness 编不过 | fuzz 回归门失效 | `1984080c`（12-25，拉取前） | fuzz 构建 |
| F7 | 驱动脚本把“失败用例数”当成异常退出码 | ≥2 个失败时中止第二个方向、不出产物 | 既有 | 首轮矩阵 |
| F8 | 用例超时后 sim 容器残留，下一格被静默黑洞 | quiche × retry 假失败 | 既有（本机 runner 工作区未打补丁） | quiche × retry |

修复后的最终代码：

- 本地 ctest 3333 项 0 失败（4 项跳过）；`clang-tidy` 对改动文件及其头文件闭包 0 发现。
- ASan + UBSan 全量单测与基线对比：没有内存错误，没有 UBSan 报告，没有新增失败。
- ASan 镜像 smoke：38 格全部通过，零 sanitizer 报告。
- fuzzer 第 2 轮：10 个 harness 全部跑满，零 crash、零泄漏、零超时。
- interop 全矩阵（最终镜像）：服务端 76 成功 / 2 失败 / 6 不支持，客户端 89 / 2 / 9。4 个失败格里 2 个是已知的，另外 2 个是 30% 丢包场景的随机尾部，复跑均通过。
- A/B 压测：没有性能下降，H3 吞吐几何平均 +10%。

各类验证的命中情况值得注意：**F2、F3 只有 fuzzer 抓到，F6 只有 fuzz 构建抓到**。F2、F3 的路径单测没走到，sanitizer 全量单测在修复前的树上跑过也没有报；38 格的 ASan smoke 同样在修复前跑过，也是干净的。F1 只有真实对端加丢包才暴露。

## 1. 范围与方法

| 验证 | 配置 | 回答什么问题 |
|---|---|---|
| interop 全矩阵 | quic-interop-runner，fiber 作服务端 × 4 个客户端 × 21 场景，作客户端 × 5 个服务端 × 20 场景 | 与真实实现的协议互通 |
| ASan + UBSan 单测 | clang 20，当前树与基线 `4de29096` 各建一棵树跑全量，对比失败集合 | 内存安全、未定义行为 |
| ASan 镜像 smoke | g++ + ASan 的 interop 镜像跑 `--smoke`（38 格） | 真实流量下的内存安全 |
| fuzzer | 6 个 QUIC + 4 个 TLS harness：回放已提交语料，再各跑 12 / 6 分钟两轮 | 单测没想到的输入 |
| A/B 压测 | `lite_nginx`，基线与当前树同机交错：稳态 21 格 × 3 对、完整握手突发（H1s / H2 / H3）、开环尾延迟 | 性能是否下降 |

下文的场景简写：L1 = `handshakeloss`，C1 = `handshakecorruption`（都是 30% 丢包 / 损坏），M = `multiplexing`，CM = `connectionmigration`。interop 全矩阵共 184 格，其中 15 格按设计不支持，实际运行 169 格。

## 2. 发现详情

### F1 服务端把紧跟 client Finished 的 ACK 当成错误（协议回归）

- **现象**：fiber 作服务端对 picoquic 的 `handshakeloss`、`handshakecorruption` 失败。每个场景 50 条连接里各有多条连上后拿不到响应，最后 idle 超时。
- **根因**：`cac88222` 把握手状态外置后，`find_packet_number_space()` 对已丢弃的加密层返回空指针（旧代码恒返回有效引用）。服务端处理 Handshake 包时，client Finished 让 TLS 握手完成并当场丢弃 Handshake 空间；若同一包里 ACK 帧排在 CRYPTO 之后，处理到 ACK 时空间已不存在，`quic_handle_ack_frame` 返回 NotFound，`process_decoded_packet` 帧循环中途返回，循环之后的 Initial 空间回收和 `path->validated = true` 全部跳过。
- **触发条件**：picoquic 原始 Finished 包是 ACK 在前，重传时变成 CRYPTO 在前，所以概率等于首个 Handshake 包的丢失率。实测 `handshakeloss` 15/50、`handshakecorruption` 12/50 条连接中招。quiche / ngtcp2 / quic-go 的重传帧序不同，不触发。
- **后果**：Initial 密钥残留，握手后仍发 Initial 探测；路径未验证，服务端全程受 3× 反放大限制。发送字节逼近上限后，`build_send_datagram` 在 Initial 层因 1200 字节填充放不下而返回 Blocked，连接被移出就绪队列且没有定时器重试，连应用层 PING 都发不出，最终响应重传饿死。
- **修复**：`src/quic/QuicPacketProcessor.cpp`，ACK 帧所属空间已丢弃时忽略该帧。
- **回归材料**：`QuicTlsSessionTest.ServerFinishesHandshakeWhenAckTrailsFinishedInSamePacket`（撤掉修复即失败）。

### F2 非法对端传输参数导致堆释放后使用

- **现象**：fuzzer 启动约一分钟即报 `heap-use-after-free`，位置 `QuicTlsSession::apply_peer_transport_params()`，客户端和服务端两侧的 harness 都能触发。
- **根因**：对端传输参数解析失败时，引擎回调把错误码记在握手状态上并推迟关闭。`apply_peer_transport_params()` 先 `connection_.close()`，再读 `hs->peer_transport_params_error`；而 `f363d338` 起 `close()` 会同步调用 `release_on_close()` 释放引擎。
- **触发与影响**：任何对端发来非法传输参数即触发，属于远端可触发。读到的是 2 字节错误码，向上返回后被丢弃，连接本来就在关闭，实际危害有限；但它是真实的释放后使用，ASan 构建下直接崩溃。
- **归因**：6 个 crash 输入在基线 `4de29096` 的 harness 上全部干净退出，在当前代码上全部触发。
- **修复**：`src/quic/QuicTlsSession.cpp`，先取出错误码再 `close()`。
- **回归材料**：`QuicTlsSessionTest.InvalidPeerTransportParamsReportsParseErrorAcrossClose`（撤掉修复时被 ASan 报出同一处）；fuzz 种子 `quic_client_fuzzer/client-invalid-peer-transport-params`、`quic_endpoint_fuzzer/server-invalid-peer-transport-params`。

### F3 STREAM 帧长度在 varint 边界算错，触发断言（进程 abort）

- **现象**：`FIBER_ASSERT failed: r.has_value()`，位置 `QuicStreamSendQueue::encode_stream_frame`。`quic_connection_fuzzer` 和 `quic_network_fuzzer` 各报一次。
- **根因**：带长度的 STREAM 帧放不下全部数据时要截断，截断长度用“不动点迭代”算两轮：`max_data = remaining - varint_len(max_data)`。数据量正好压在 varint 边界上时这个迭代没有不动点——剩 65 字节空间、有 64 字节待发时，64 需要两字节长度（放不下），63 只需一字节（放得下），迭代在 64 和 63 之间摆动，最后停在 64，帧比包宽 1 字节。
- **引入过程**：算术缺陷从最初的 send queue 提交（`02d0649e`）就存在。基线里写不下只是返回错误，连接以 InternalError 关闭；`d7da2807` 把这一步换成 `FIBER_ASSERT`，并引入多段合并扫描。**`FIBER_ASSERT` 没有 NDEBUG 门控，Release 构建里失败就是 abort**，所以后果从“连接重置”变成了“进程崩溃”。
- **触发与影响**：需要某个 STREAM 帧恰好剩 65 字节空间，而流上恰好有 64 字节就绪。小包场景下更容易出现。对端可以通过 ACK 和流控影响帧的位置，属于远端或流量可触发的进程崩溃（DoS）。interop 矩阵和此前的压测都没有撞到过。
- **归因**：两个 crash 输入在基线 harness 上不崩。
- **修复**：`src/quic/QuicStreamSendQueue.cpp`，对 4 种 varint 编码长度各取可行最大值再取最大。
- **回归材料**：`QuicStreamSendQueueFrameTest.ShortFrameTakesTheWidestPayloadThatFitsAtAVarintBoundary`（撤掉修复时测试进程以同一断言 abort）；fuzz 种子 `quic_connection_fuzzer/` 与 `quic_network_fuzzer/` 下的 `short-stream-frame-varint-boundary`。

### F4 libc++ 下编译失败

`b396c785` 在 `src/quic/QuicLossRecovery.cpp` 写了 `std::max(std::int64_t, chrono::milliseconds::rep)`。`chrono` 的 `rep` 在 libc++ 下是 `long long`，在 libstdc++ 下是 `long`，模板推导冲突。interop 镜像用 g++ 构建，所以之前没暴露；本机标准工具链下 HEAD 编译不过。已改为显式模板实参。

### F5 clang-tidy 两处

`bd48fed0` 在 `QuicUdpEndpoint.h` 和 `Http3ServerOptions.h` 各写了一处 `16U * 1024U`，触发 `bugprone-implicit-widening-of-multiplication-result`。已改为 `std::size_t{16} * 1024`。

### F6 QUIC 的 fuzz harness 编不过

`1984080c` 把端点的 `socket_` 从指针改成值成员后，`fuzz/QuicFuzzCommon.h` 里仍在用 `->`。fuzz 目录的编译单元只存在于 `build-fuzz` 树，日常构建和 tidy 都碰不到，所以从那之后 6 个 QUIC harness 一直编不过。已改为 `.`。

### F7 驱动脚本退出码

`scripts/run_quic_interop.sh` 假设 run.py 的退出码非 0 即 1，实际是失败用例数。失败 ≥2 时脚本把它当成环境错误，中止第二个方向且不产出 matrix 和 summary。首轮全矩阵就撞上了。已删掉该检查，以结果 JSON 为准。

### F8 runner 超时后 sim 残留

`interop.py` 在用例超时后调用 `docker compose stop` 时没带环境变量，Compose v5 因空的卷挂载报错，什么都没停。下一格的 sim 没有重启，ARP 缓存仍指向旧的 server 容器，客户端的包全部被转发到已不存在的 MAC 地址，表现为 quiche × retry 静默失败。`feature/quic_interop_runner_report.md` §3.25 记过这个修法，但之前只在另一台机器上打过。本机的 runner 工作区已补上（`temp/quic-interop-runner/interop.py`，不入库）。

### 默认值变更（已确认）

`bd48fed0` 把 `QuicUdpEndpoint::EndpointOptions::max_connections` 和 `Http3ServerOptions::max_connections_per_shard` 的默认值从 1024 提到了 16384。属于有意为之，不算缺陷。

## 3. 验证结果

### 3.1 interop 全矩阵

12-27 一共跑了三轮全矩阵：首轮用拉取后的代码，第二轮只带 F1 的修复，最后一轮带全部修复。

| 方向 | 首轮 `20261227-142446` | 修复 F1 后 `20261227-162253-full-after-fix` | 最终代码 `20261227-232201-final-full` | 12-05 基线 |
|---|---|---|---|---|
| fiber 作服务端 | 74 成功 / 4 失败 / 6 不支持 | 75 / 3 / 6 | 76 / 2 / 6 | 77 / 1 / 6 |
| fiber 作客户端 | 89 / 2 / 9 | 90 / 1 / 9 | 89 / 2 / 9 | 89 / 2 / 9 |

12-05 基线的服务端一列按同口径去掉了 quiche 的 4 格按设计不支持的 CM（当时的原始记录是 77 / 1 / 10）。

| 方向 | 失败格 | 基线 | 首轮 | 修复 F1 后 | 最终代码 | 归因 |
|---|---|---|---|---|---|---|
| 服务端 | quiche × M | ✕ | ✕ | ✕ | ✕ | 已知的 quiche 客户端缺陷 |
| 服务端 | picoquic × L1 | ✓ | ✕ | ✓ | ✓ | **F1** |
| 服务端 | picoquic × C1 | ✓ | ✕ | ✓ | ✓ | **F1** |
| 服务端 | quiche × retry | ✓ | ✕ | ✓ | ✓ | F8 |
| 服务端 | quiche × L1 | ✓ | ✓ | ✕ | ✓ | 随机尾部，§4.2 |
| 服务端 | quic-go × C1 | ✓ | ✓ | ✕ | ✓ | 随机尾部，§4.1 |
| 服务端 | quiche × C1 | ✓ | ✓ | ✓ | ✕ | 随机尾部，§4.2 |
| 客户端 | ngtcp2 × CM | ✕ | ✕ | ✕ | ✕ | 已知的判定器严格性 |
| 客户端 | quiche × C1 | ✓ | ✕ | ✓ | ✓ | 随机尾部，§4.2 |
| 客户端 | nginx × L1 | ✓ | ✓ | ✓ | ✕ | 随机尾部，§4.3 |

修复 F1 后，丢包 / 损坏场景里“Initial 空间未回收”的连接数全部为 0（修复前 picoquic 两格分别有 15 和 12 条）。

**最终代码的全矩阵**（184 格，15 格按设计不支持，实际运行 169 格）：

- 服务端 ngtcp2、picoquic 两行各 21 格全部通过，quic-go 一行 19 格全部通过（另 2 格按设计不支持）。
- fiber 端点在 167 格退出码为 0；退出码非 0 的只有 1 格，是 nginx × L1 失败时客户端报告下载失败（退出码 1）；另 1 格 quiche × M 是 runner 60 秒超时，没有退出记录。server / client 容器里没有任何崩溃签名。
- 八个丢包 / 损坏场景（4 个客户端 × L1 / C1）共 357 条连接，握手完成后 Initial 空间残留为 0。
- 最终矩阵里的两个新失败格（quiche × C1、nginx × L1）在复跑中全部通过（分别 2 / 2 和 3 / 3）。

### 3.2 ASan + UBSan 单测

当前树与基线各建一棵 sanitizer 树跑全量，对比失败集合：

| | 基线 `4de29096` | 当前树（最终代码） |
|---|---|---|
| 测试数 | 2745 | 2916 |
| 失败 | 73 | 78 |
| 其中 TLS 测试夹具泄漏 | 72 | 77（72 个与基线同名同点，5 个是基线里没有的新测试） |
| 其中 ASan 下过慢的超时 | 1 | 1（同一个用例） |
| 内存错误（越界、释放后使用等） | 0 | 0 |
| UBSan 报告 | 0 | 0 |
| QUIC / HTTP3 / UDP 相关套件 | 671 通过，0 失败 | 759 通过，0 失败 |

失败集合的差集：当前树新增 5 个失败，全部是基线里不存在的测试，泄漏位置是同一类夹具；基线独有 0 个。两边的 sanitizer 输出里只有 LeakSanitizer 的泄漏报告，没有 AddressSanitizer 的内存错误，没有 UBSan 的运行时错误，没有 `FIBER_ASSERT`。

夹具泄漏全部落在测试代码：`load_cert()`（`PEM_read_bio_X509` 的结果没有释放）占七成，其余是 `load_key()` 和测试里充当对端的 BoringSSL 辅助类（`BoringServer` / `BoringClient` 等）。超时的用例是 `GzipEncoderExtendedTest.IsizeWrapsModulo2To32AndCrcMatches`，无优化的 sanitizer 构建下要跑十分钟以上。

F2 和 F3 不在这个结果里：修复前的树同样跑过，没有测到这两条路径。

### 3.3 ASan 镜像 smoke

`20261227-191013-smoke-asan`：38 格全部通过，没有任何 sanitizer 报告，fiber 端点在每一格都正常退出。镜像只能开 ASan，原因见 §4.6。

### 3.4 fuzzer

| 轮次 | 状态 | 结果 |
|---|---|---|
| 第 0 轮（19:18，约 1 分钟） | 修复 F2 之前 | 6 个 crash 输入，全部是 F2 |
| 第 1 轮（19:36 – 20:23） | 修复 F2 之后，从头开始 | 回放全过；10 个 harness 中 2 个报 crash（都是 F3，发现后即中止），其余 8 个正常结束 |
| 第 2 轮（20:36 – 21:25） | 修复 F2、F3 之后，接着第 1 轮的输入 | 回放全过；**10 个 harness 全部跑满，零 crash、零泄漏、零超时** |

第 1、2 轮里 QUIC harness 各 12 分钟、TLS 各 6 分钟，`-fork=7`。新发现的覆盖输入：第 1 轮 QUIC harness 每个 749 – 2761 个（最多的是 `quic_network_fuzzer`），TLS 每个 287 – 494 个；第 2 轮接着这些输入继续，合计又新增 1760 个（单个 harness 1 – 734 个）。回放时的覆盖数（以 `quic_connection_fuzzer` 为例）从 2223 涨到 3485。

入库的语料很小：每个 harness 的 `fuzz/corpus/` 只有 6 – 34 个种子，这次新发现的约 1.4 万个覆盖输入都只在 `temp/fuzz-work/` 下，没有入库。修复后的 13 个 harness 的语料 + 回归种子回放（`ctest --test-dir build-fuzz`）13 / 13 通过，其中 TLS / QUIC 的回归种子共 9 个，含这次新增的 4 个。

### 3.5 A/B 压测

**没有性能下降；H3 明显变快。** 基线 `4de29096` 与当前树（HEAD 加本报告的修复）各自构建 `lite_nginx`（clang 20 + libc++，Release + LTO），同一台机器交错配对：奇数对基线先跑，偶数对当前树先跑。SUT 固定 2 个 CPU、2 个 worker，负载与 12-26 的压测报告相同。共 109 对样本，全部有效。

**稳态吞吐与每请求 CPU**（21 格 × 3 对；数值是配对新 / 旧比值的中位数，再按路径取几何平均）：

| 路径 | 格数 | 吞吐 | 每请求 CPU | 格内范围 | 变快 ≥ 2% | 变慢 ≥ 2% |
|---|---:|---:|---:|---|---:|---:|
| H1 明文（对照，不涉及 TLS / QUIC） | 3 | 0.998 | 1.001 | 0.995 – 1.004 | 0 | 0 |
| H1 + TLS | 6 | 1.008 | 0.992 | 0.985 – 1.018 | 0 | 0 |
| H2 | 5 | 1.020 | 0.980 | 1.007 – 1.029 | 2 | 0 |
| H3 | 7 | **1.104** | **0.906** | 1.028 – 1.244 | 7 | 0 |

对照组三格的中位数落在 0.995 – 1.004，噪声底约 ±0.5%。H3 的 7 格全部变快：

| 格 | 基线 RPS | 当前 RPS | 吞吐比 | CPU 微秒 / 请求 |
|---|---:|---:|---:|---|
| `h3/post_discard_1m` | 559 | 695 | 1.244 | 3,576 → 2,874 |
| `h3/post_echo_64k` | 4,782 | 5,729 | 1.203 | 418 → 349 |
| `h3/get256k` | 3,776 | 4,290 | 1.128 | 529 → 466 |
| `h3/get1k` | 86,659 | 92,039 | 1.055 | 23 → 22 |
| `h3/get16k` | 40,525 | 42,504 | 1.046 | 49 → 47 |
| `h3/get64k` | 14,129 | 14,747 | 1.043 | 141 → 135 |
| `h3/get1m` | 1,077 | 1,108 | 1.028 | 1,856 → 1,805 |

`h3/get256k` 基线一侧的 CV 有 9.4%（比值区间 1.090 – 1.311），提升幅度本身是确定的。低于基线的格只有 3 个：`h1s/get16k` 0.985（−1.5%，每请求 CPU +1.5%）以及对照组的 `h1c/get1k` 0.995、`h1c/get1m` 0.996，后两个在噪声底内。

**完整握手**（每次握手含 TLS / QUIC 握手和一次 1 KiB 请求）：

| 格 | 对数 | 基线 连接/秒 | 当前 | 吞吐比（中位，区间） | CPU 微秒 / 握手 |
|---|---:|---:|---:|---|---|
| `h1s × 1000` | 3 | 1,559 | 1,519 | 1.003（0.962 – 1.025） | 1,110 → 1,110 |
| `h2 × 1000` | 3 | 1,520 | 1,555 | 1.034（1.011 – 1.066） | 1,160 → 1,130 |
| `h3 × 400` | 10 | 1,391 | 1,477 | 1.060（0.978 – 1.158） | 1,150 → 1,075 |
| `h3 × 800` | 10 | 1,445 | 1,450 | 1.017（0.943 – 1.050） | 1,156 → 1,112 |

吞吐比是逐对相除后取中位数；基线和当前两列是各侧样本各自的中位数，可能来自不同的配对，所以两列相除不等于吞吐比（`h1s × 1000` 就是这样）。QUIC 握手的 CPU 下降 4% – 7%。`h3 × 400` 的吞吐比 CV 约 4%，只能看趋势。

**开环尾延迟**（相同到达速率，各 5 对；p50 / p99 / p999，毫秒）：

| 格 | 速率 | 基线 | 当前 |
|---|---|---|---|
| `h3/get1k` | 38,789 / 秒 | 1.73 / 4.12 / 6.00 | 1.79 / 4.03 / 5.67 |
| `h2/get1k` | 55,836 / 秒 | 0.28 / 1.22 / 1.77 | 0.26 / 1.02 / 2.02 |
| `h2/get64k` | 6,326 / 秒 | 0.41 / 0.95 / 1.26 | 0.40 / 0.95 / 1.29 |
| `h1s/get64k` | 6,308 / 秒 | 0.38 / 0.76 / 1.08 | 0.37 / 0.71 / 0.94 |

12 个分位数里只有 3 个朝坏方向变，幅度都在 0.3 毫秒以内：`h2/get1k` 的 p999（1.77 → 2.02，+0.25 毫秒，同一格的 p99 反而从 1.22 降到 1.02）、`h3/get1k` 的 p50（+0.06 毫秒）和 `h2/get64k` 的 p999（+0.03 毫秒）。12-27 上午的上一轮 A/B（`temp/ab-regress/AB_REPORT.md` §6.2）在 `h2/get1k` 上也看到 p999 偏高，调整 glibc malloc 参数后 p999 回落。

### 3.6 本地检查

最终代码（12-28 00:40 复核）：ctest 3333 项，3329 通过、0 失败，4 项需要外部服务的互操作测试跳过；`./run_tidy.sh` 对改动文件及其头文件闭包（59 个编译单元）0 发现；`./format_code.sh` 无残留。另外用 `-p build-fuzz` 对全树跑了一遍 tidy，只有 §4.7 那一处既有发现。

## 4. 非回归的观察

### 4.1 quic-go × L1 / C1 每格约三分之一概率失败（存量）

quic-go 的 ClientHello 分两包，服务端首包只能回纯 ACK，拿不到 RTT 采样，握手 flight 的 PTO 按初始 RTT 997 毫秒起翻倍：副本间隔 997 / 1994 / 3988 毫秒，第五份在 15 秒。quic-go 的握手超时是 10 秒，窗口内只有 4 份；30% 丢包下四份全丢的概率每连接约 0.8%，50 条连接累计约 33%。

12-03 的基线抓包（`logs_p3_c1_ptofix`）里副本间隔逐个相同、需要重传的连接分布也相同（50 条里 35 / 11 / 4 条）。这两格 12-27 共跑 10 次，7 过 3 败。服务端握手 PTO 的退避不封顶，只有客户端握手 PTO 封顶 1 秒。

### 4.2 应用层 PTO 探测只带 PING（存量）

`quic_queue_pto_probe_frames` 只对 Initial / Handshake 层重传 CRYPTO，应用层探测固定发两个 PING。响应包和它的重传各丢一个、之后对端报告缺口的 ACK 再连续丢失时，服务端只能等 PTO 退避（0.5 / 1 / 2 / 4 / 8 / 17 秒），探测包到了也不带数据，对端 idle 超时。修复 F1 后那轮矩阵里 quiche × L1 那条连接 6 个 ACK 丢了 5 个；最终矩阵里 quiche × C1 那格则是响应包和重传各丢一次，之后的探测都不带数据。客户端方向 quiche × C1 首轮的失败是同一类尾部（该连接服务端发的 13 个包坏了 8 个）。这三格 12-27 共跑 22 次，失败 3 次。

### 4.3 nginx × L1 偶发失败（存量）

这条连接的失败链（`nginx_fiber/handshakeloss` 第 11 条连接，客户端与 nginx 两侧 pcap 对照）：

- nginx 的首个 flight（Initial 里的 ServerHello 加 Handshake flight）在途中损坏。
- nginx 的 PTO 比客户端的重传早到 1 毫秒，它发出两个 Initial PING，排进了 Initial 发送队列的最前面。
- 客户端重传 ClientHello，nginx 收到后重发 ServerHello——nginx 只在收到重复的 ClientHello 时才重发，而且每次只重发队列里最旧的那个包。这份 ServerHello 又在途中损坏。
- 客户端第二次重传 ClientHello，nginx 这次重发的是队列里最旧的包，也就是那个 PING，直接丢弃，ServerHello 没有再发。
- 此时客户端的 ClientHello 已被 nginx 确认，按设计只发 PING 探测；nginx 对每个探测只回 ACK。两边互相等到客户端 30 秒超时。

12-27 共跑 6 次，5 过 1 败。客户端有一个可行的改进：握手卡在等待 ServerHello 时，如果收到无法解密的 Handshake 包，说明对端的 flight 已经到了、只是携带 ServerHello 的 Initial 包丢了，这时重新发送 ClientHello 比发 PING 更有效。未做。

### 4.4 `Blocked` 之后连接失去调度（潜在）

`build_send_datagram` 返回 Blocked 时，`flush_connection` 把连接移出就绪队列，没有任何定时器重试，要等下一个事件才会重新调度。F1 的后果链之所以是“彻底静默”而不只是“变慢”，就是因为这个。路径验证正常的情况下不会触发。

### 4.5 TLS 测试夹具泄漏

77 个 TLS 测试在 LeakSanitizer 下报泄漏，泄漏栈全部落在测试代码：`load_cert()`、`load_key()` 和充当对端的 BoringSSL 辅助类（§3.2）。库本身的稳态路径没有泄漏。

### 4.6 GCC 的 UBSan 插桩编不过本项目

GCC 的 UBSan 会在 constexpr 函数的数组下标处插入空指针检查，导致 TLS 套件注册表的常量求值失败（`TlsSuitePreference.h:41`）。sanitizer 构建需要用 clang。另外 GCC 的 ASan 插桩会触发 BoringSSL 生成代码的 `-Werror=stringop-overflow` 误报。

### 4.7 一处既有的 clang-tidy 发现

`src/http/Http2Connection.cpp:185` 有一个多余的 `static_cast<std::int32_t>`，这行写于 2026-07。与本次改动无关，没有处理。

## 5. 后续建议

按价值排序：

1. **QUIC / TLS 改动后把 fuzz 回放和一轮短 fuzz 列为必跑**，并把 `build-fuzz` 加进日常构建。F2、F3 只有 fuzzer 抓到，F6 只有 fuzz 构建抓到。
2. **interop 验证的间隔别再拉长**。上一次全量验证到这次之间积累了 89 个提交；至少在每批重构后跑一次 `--smoke`（38 格，约 5 分钟）。
3. **把这次 fuzz 发现的约 1.4 万个覆盖输入精简后入库**。现在每个 harness 只有 6 – 34 个种子，下一轮 fuzz 又要从头找这些路径。
4. **应用层 PTO 探测携带未确认的流数据**，消除 §4.2 的尾部。
5. **给服务端握手 PTO 封顶，或让首包可被确认以尽早拿到 RTT 采样**，消除 §4.1 约三分之一的随机失败。
6. 客户端在等待 ServerHello 时收到无法解密的 Handshake 包，改为重发 ClientHello（§4.3）。
7. `Blocked` 之后补一个定时器重试，让连接不会彻底失去调度（§4.4）。
8. 修复 TLS 测试夹具泄漏，让 LeakSanitizer 的信号变干净（§4.5）。
9. 处理 §4.7 的 tidy 发现。

## 6. 改动清单

| 文件 | 内容 |
|---|---|
| `src/quic/QuicPacketProcessor.cpp` | F1 修复 |
| `src/quic/QuicTlsSession.cpp` | F2 修复 |
| `src/quic/QuicStreamSendQueue.cpp` | F3 修复 |
| `src/quic/QuicLossRecovery.cpp`、`include/fiber/quic/QuicUdpEndpoint.h`、`include/fiber/http/Http3ServerOptions.h` | F4、F5 |
| `fuzz/QuicFuzzCommon.h` | F6 |
| `scripts/run_quic_interop.sh` | F7 |
| `include/fiber/quic/QuicTlsSession.h` | 为测试加 `friend struct QuicTlsSessionTestAccess` |
| `tests/QuicTlsSessionTest.cpp` | F1、F2 的回归测试；helper 拆出 `with_handshake_pair` 并加 `HandshakeStage` |
| `tests/QuicStreamSendQueueFrameTest.cpp` | F3 的回归测试 |
| `fuzz/regressions/`（新增 4 个文件） | F2、F3 的回归种子 |

合计 11 个文件改动（+267 / −21）加 4 个种子文件和本报告。runner 工作区的补丁（F8）在 `temp/` 下，不入库。

## 7. 复现方法

这次用到的脚本按原样留了一份在 `temp/quic-validation-20261227/tools/`（不入库，路径是当时的硬编码）。

```bash
# interop 全矩阵（约 50 分钟，不含镜像构建）；--smoke 是 38 格基线（约 5 分钟）
scripts/run_quic_interop.sh --build --save-files --out-dir temp/interop-results/<时间戳>

# 本地 libc++ 构建 + 全量单测 + 静态检查
cmake -S . -B build -DCMAKE_C_COMPILER=clang-20 -DCMAKE_CXX_COMPILER=clang++-20
cmake --build build -j && ctest --test-dir build && ./run_tidy.sh

# fuzzer（本机：clang-20 + libc++ + libstdc++ 垫片；依赖目录先用已有的 BoringSSL 源码播种）
cmake -S . -B build-fuzz -DFIBER_BUILD_FUZZERS=ON -DCMAKE_BUILD_TYPE=RelWithDebInfo \
      -DFIBER_USE_LIBCXX=ON -DFIBER_BUILD_APPS=OFF -DFIBER_BUILD_EXAMPLES=OFF -DFIBER_BUILD_TESTS=OFF \
      -DCMAKE_C_COMPILER=clang-20 -DCMAKE_CXX_COMPILER=clang++-20 \
      -DFIBER_DEPS_DIR=$PWD/temp/_deps_fuzz -DCMAKE_EXE_LINKER_FLAGS='-Wl,--no-as-needed -lstdc++'
cmake --build build-fuzz -j && ctest --test-dir build-fuzz
./build-fuzz/fuzz/quic_connection_fuzzer -fork=7 -max_total_time=720 -artifact_prefix=<work>/ \
    work fuzz/corpus/quic_connection_fuzzer fuzz/regressions/quic_connection_fuzzer

# sanitizer 单测树（基线树：先 git archive 4de29096 | tar -x -C temp/src-4de29096，
# 换掉 -S / -B 和 FIBER_DEPS_DIR；两棵树的依赖目录必须分开）
cmake -S . -B build-asan -DCMAKE_C_COMPILER=clang-20 -DCMAKE_CXX_COMPILER=clang++-20 \
      -DFIBER_USE_LIBCXX=ON -DFIBER_STATIC_LIBCXX=OFF -DFIBER_ENABLE_LTO=OFF \
      -DFIBER_BUILD_APPS=OFF -DFIBER_BUILD_EXAMPLES=OFF -DFIBER_BUILD_FUZZERS=OFF \
      -DCMAKE_C_FLAGS="-fsanitize=address -fno-omit-frame-pointer -g" \
      -DCMAKE_CXX_FLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer -g -stdlib=libc++ -isystem /usr/lib/llvm-20/include/c++/v1" \
      -DFIBER_DEPS_DIR=$PWD/temp/_deps_asan
cmake --build build-asan --target fiber_tests -j
ASAN_OPTIONS=detect_leaks=1:detect_stack_use_after_return=1:halt_on_error=1 \
UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 LSAN_OPTIONS=print_suppressions=0 \
ctest --test-dir build-asan -j12 --timeout 180 --output-on-failure

# A/B：基线与当前树各构建 lite_nginx（参数见 tools/bench_build.sh）
bash temp/openresty-benchmark-work/ab_driver3.sh <out> --pairs 3 --old <基线 lite_nginx> --new <当前 lite_nginx>
HS_SPECS='"h3 400" "h3 800"' bash temp/openresty-benchmark-work/ab_driver3.sh <out> --pairs 10 --cells handshake \
    --old <基线 lite_nginx> --new <当前 lite_nginx>
AB_RPS=38789 bash temp/openresty-benchmark-work/ab_driver3.sh <out> --pairs 5 --cells h3/get1k \
    --old <基线 lite_nginx> --new <当前 lite_nginx>
python3 -I temp/openresty-benchmark-work/ab_analyze.py <out>
```

两个坑：`ab_driver3.sh` 的 `HS_SPECS` 不显式传时默认值会丢引号，生成了 `h1s_c`、`1000_c` 这样的垃圾格，握手格要显式传；sanitizer 的两棵树如果共用一个 `FIBER_DEPS_DIR` 并行构建，会互相覆盖依赖的构建目录。

## 8. 产物索引

`temp/` 不入库。

| 内容 | 位置 |
|---|---|
| interop 首轮（修复前） | `temp/interop-results/20261227-142446/` |
| interop 修复 F1 后的全矩阵 | `temp/interop-results/20261227-162253-full-after-fix/` |
| interop 最终代码的全矩阵 | `temp/interop-results/20261227-232201-final-full/` |
| 定向复跑（12-27 的 tail-1 / tail-2，12-28 的 quiche × C1、nginx × L1） | `temp/interop-results/20261227-171324-*`、`-171720-*`、`20261228-00*` |
| ASan 镜像 smoke | `temp/interop-results/20261227-191013-smoke-asan/` |
| ASan 镜像的 Dockerfile | `temp/interop-asan/Dockerfile` |
| sanitizer 单测树 | `build-asan/`、`build-asan-base/`（基线源码树 `temp/src-4de29096/`） |
| fuzz 工作目录（三轮的新输入和 crash 文件） | `temp/fuzz-work/` |
| A/B 压测 | `temp/ab-regress/20261227-215252-old4de29096-new6019970e+fixes/`，汇总在同目录 `ab_table.txt` |
| 这次的脚本 | `temp/quic-validation-20261227/tools/` |
