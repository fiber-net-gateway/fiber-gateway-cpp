# `fiber-gateway-cpp` 接入官方 `quic-interop-runner` 可执行计划

> 编写日期：2026-12-02  
> 适用基线：`master`（C++23、`fiber_lib` 自研 TLS 1.3 + QUIC v1/v2 + HTTP/3）  
> 参考对象：官方 [quic-interop-runner](https://github.com/quic-interop/quic-interop-runner)、[quic-network-simulator](https://github.com/quic-interop/quic-network-simulator)，以及 [temp/quicX/test/interop](../temp/quicX/test/interop/)

---

## 1. 目标与成功标准

将本项目的 QUIC（RFC 9000 / 9001 / 9002 / 9368 / 9369）与 HTTP/3（RFC 9114 / 9204）接入官方 `quic-interop-runner`（简称 QIR），建立**跨实现**的协议一致性与互操作验证闭环，弥补当前仅对照单机 Nginx 1.31.3 的盲区。

### 里程碑验收目标

- **M1（最小闭环）**：`fiber` 镜像可独立构建，自测 `fiber <-> fiber` 通过 `handshake / transfer / http3 / retry / resumption / zerortt / v2 / ecn`，且 `tshark` 能使用本程序导出的 `SSLKEYLOGFILE` 正确解密全部流量。
- **M2（主流对端联调）**：`fiber` 同时作为 Server 和 Client 对抗至少 5 个主流实现（`ngtcp2`、`picoquic`、`quiche`、`quic-go`、`nginx`），首批核心传输与 H3 场景（18~20 个）无阻塞性失败，所有失败项有可复现 pcap 与根因记录。
- **M3（专项迁移与回归脚本）**：补齐 `keyupdate` 主动触发、`chacha20` 客户端套件筛选、`ipv6` 双栈、以及按需扩展的 `connectionmigration`，提供一键构建与抽测脚本，不破坏现有 `ctest`、`./run_tidy.sh`、`scripts/check_ssl_free.sh` 门禁。

---

## 2. 代码现状盘点与缺口分析

对照官方 QIR 的 24 个场景（22 个一致性场景 + 2 个吞吐测量场景），当前仓库已有能力与缺口如下：

| 能力项 | 当前代码现状 | 缺口与改造量 |
|---|---|---|
| **QUIC v1/v2 & 兼容协商** | 已完整实现：[QuicVersion.h](../include/fiber/quic/QuicVersion.h)、`QuicConnection::transition_version()`、`Http3ClientConnection::connect_negotiating()` | 无缺口（interop 需支持 `--quic-version` 与 `versionnegotiation` 配置） |
| **Retry & `NEW_TOKEN`** | 已完整实现：[QuicUdpEndpoint.h](../include/fiber/quic/QuicUdpEndpoint.h) `ServerAdmissionOptions::retry` / `issue_new_token` | 无缺口 |
| **1-RTT 恢复 & 0-RTT** | 已完整实现：[QuicClientConnect.h](../include/fiber/quic/QuicClientConnect.h) `QuicClientCacheOps`、[TlsConfig.h](../include/fiber/tls/TlsConfig.h) `TlsTicketService` + `TlsSessionState` | interop client 需实现 `QuicClientCacheOps` 的内存/文件序列化（同一进程内或跨连接复用来满足 `resumption` / `zerortt`） |
| **ECN** | 已完整实现且默认开启探测：[QuicPath.h](../include/fiber/quic/QuicPath.h) `ecn_state = QuicEcnState::Testing`、[QuicAckHandler.cpp](../src/quic/QuicAckHandler.cpp) | 无缺口，需在 ns-3 环境中实测验证 |
| **Key Update** | 被动响应与 AEAD 计数触发已实现：[QuicConnection.cpp](../src/quic/QuicConnection.cpp#L1339) `prepare_application_packet_encryption()`、`apply_peer_key_update()` | **小缺口**：缺少应用层主动触发一次 Key Update 的入口（如 `QuicConnection::request_key_update()`），客户端 `keyupdate` 场景需要 |
| **ChaCha20-Poly1305** | 底层 AEAD/HP 与 TLS 1.3 套件 `0x1303` 已实现：[TlsCipherSuites.h](../include/fiber/tls/handshake/TlsCipherSuites.h)、[QuicCrypto.cpp](../src/quic/QuicCrypto.cpp) | **小缺口**：[TlsClientHandshakeShared.cpp](../src/tls/handshake/TlsClientHandshakeShared.cpp#L49) 当前固定发送 `tls_effective_suite_order()`；客户端 `chacha20` 场景需要可选的套件限制字段（服务端已支持按对端列表协商 ChaCha20） |
| **`SSLKEYLOGFILE` 导出** | **缺失** | **必补前置**：QIR 依赖 `tshark` 读取 NSS Key Log 解密 pcap 以判定 `resumption / zerortt / keyupdate / chacha20 / ecn / v2` 等用例 |
| **`hq-interop` (HTTP/0.9) 驱动** | **缺失**（仓库现有 `http3_benchmark_*` 仅支持 `h3`） | **必补前置**：QIR 中除 `http3` 外其余 23 个用例均跑 ALPN `hq-interop`（`GET /path\r\n` -> 裸文件流 + FIN） |
| **IPv6 / 双栈监听** | `IpAddress` / `SocketAddress` / `UdpSocket` 支持 IPv6 | 需确认 `interop_server` 同时覆盖 IPv4/IPv6（双栈 `[::]` 且 `IPV6_V6ONLY=0`，或双 `QuicUdpEndpoint`） |
| **NAT Rebinding（服务端/客户端）** | 服务端已实现 `QuicPathManager::handle_migration()` + `PATH_CHALLENGE/RESPONSE` | 服务端可直接开启 `rebind-port` / `rebind-addr`；客户端若要跑 `connectionmigration`，需补客户端主动换 socket + 路径验证 API（列入 Phase 3） |
| **宿主机运行工具** | 当前宿主机有 `python3`，**缺 `docker`、`docker compose`、`tshark >= 4.5.0`** | Phase 0 安装环境 |

---

## 3. 架构原则与目录规划

### 3.1 设计约束（对齐 `AGENTS.md`）

1. **零热路径污染**：`SSLKEYLOGFILE` 与套件筛选等扩展能力在未启用时必须零额外堆分配、仅一次空指针/空 span 判断。
2. **严守 `fiber_lib` 边界**：
   - 不引入 `<openssl/ssl.h>`，确保 `scripts/check_ssl_free.sh` 持续通过；
   - 不使用 C++ 异常（禁用 `throw`），核心路径保持 `noexcept`；
   - interop 二进制仅依赖公开头文件 `<fiber/...>`，不暴露 `src/` 私有头。
3. **可选构建，默认关闭**：新增 CMake 选项 `FIBER_BUILD_QUIC_INTEROP`（默认 `OFF`），不影响日常开发构建速度；启用后随 `clang-tidy` 检查保持 0 warning。
4. **复用仓库现有容器编译实践**：参考根目录 [Dockerfile](../Dockerfile)（Ubuntu 24.04 + `g++` + `ninja-build` + `cmake>=4.1`），运行时阶段基于官方 `martenseemann/quic-network-simulator-endpoint:latest`。

### 3.2 新增文件布局

```text
tests/interop/
├── CMakeLists.txt           # 定义 fiber_quic_interop_server / fiber_quic_interop_client
├── InteropCommon.h          # CLI/环境变量解析、SSLKEYLOGFILE writer、文件/URL 工具、会话缓存序列化
├── InteropCommon.cpp
├── InteropServer.cpp        # 双模服务端：hq-interop (QuicUdpEndpoint) + h3 (Http3Endpoint)
├── InteropClient.cpp        # 双模客户端：hq-interop (QuicUdpEndpoint) + h3 (Http3Client)
├── Dockerfile               # 多阶段构建：builder(ubuntu:24.04) -> runtime(quic-network-simulator-endpoint)
└── run_endpoint.sh          # 官方 QNS 入口脚本（/setup.sh、白名单 exit 127、wait-for-it）

scripts/
└── run_quic_interop.sh      # 本机一键构建镜像、拉取/注册官方 QIR、执行指定矩阵与汇总日志
```

---

## 4. 分阶段可执行计划

### Phase 0：宿主机环境与官方 QIR 准备

**目标**：让宿主机具备运行官方 `quic-interop-runner` 的完整能力。

1. 安装依赖（Linux）：
   - 安装 Docker Engine 与 `docker compose` v2 插件，确保当前用户可执行 `docker ps`；
   - 安装 Wireshark / `tshark >= 4.5.0`（确认 `tshark --version` 满足官方要求，旧版无法正确解析 QUIC v2）；
   - 按需加载 IPv6 过滤模块：`sudo modprobe ip6table_filter`。
2. 拉取官方 runner 到 `temp/quic-interop-runner`（不入库，沿用 `temp/` 约定）：
   ```bash
   git clone https://github.com/quic-interop/quic-interop-runner temp/quic-interop-runner
   python3 -m venv temp/quic-interop-runner/.venv
   temp/quic-interop-runner/.venv/bin/pip install -r temp/quic-interop-runner/requirements.txt
   ```
3. 预拉取官方基础镜像与 1 个对照镜像做冒烟验证：
   ```bash
   docker pull martenseemann/quic-network-simulator-endpoint:latest
   docker pull martenseemann/quic-network-simulator:latest
   ```

**Phase 0 验收**：`docker --version`、`docker compose version`、`tshark --version` 均正常，且官方 runner 对已有镜像（如 `-s ngtcp2 -c ngtcp2 -t handshake`）可跑出 `PASS`。

---

### Phase 1：最小可运行闭环（核心前置 + 双模 Endpoint + 镜像自测）

#### Step 1.1：`fiber_lib` 最小前置支持（`SSLKEYLOGFILE` 回调）

**涉及文件**：
- [include/fiber/tls/TlsConfig.h](../include/fiber/tls/TlsConfig.h)
- [include/fiber/net/TlsParams.h](../include/fiber/net/TlsParams.h)
- [src/tls/handshake/TlsClientHandshakeEngine.h](../src/tls/handshake/TlsClientHandshakeEngine.h) / `.cpp`
- [src/tls/handshake/Tls13ClientHandshake.h](../src/tls/handshake/Tls13ClientHandshake.h)
- [src/tls/handshake/TlsServerHandshakeEngine.h](../src/tls/handshake/TlsServerHandshakeEngine.h) / `.cpp`
- [src/tls/handshake/Tls13ServerHandshake.h](../src/tls/handshake/Tls13ServerHandshake.h)
- [src/quic/QuicTlsSession.cpp](../src/quic/QuicTlsSession.cpp)

**设计方案**：
1. 在 `TlsClientConfig` 与 `TlsServerConfig`（以及 `net::TlsClientParam` / `net::TlsServerParam`）增加可选回调：
   ```cpp
   using TlsKeylogCallback = void (*)(void *ctx, std::string_view label,
                                      std::span<const std::uint8_t> client_random,
                                      std::span<const std::uint8_t> secret) noexcept;
   ```
   配套 `void *keylog_ctx = nullptr;`（均默认 `nullptr`，未使用时完全无开销）。
2. 在 TLS 1.3 密钥导出点（即 `Tls13ClientHandshake` / `Tls13ServerHandshake` / `TlsClientHandshakeEngine` 的 `EarlyData`、`Handshake`、`Application` 密钥派生处），若 `cfg_.keylog != nullptr`，触发对应标准 NSS Key Log 标签：
   - `CLIENT_EARLY_TRAFFIC_SECRET`
   - `CLIENT_HANDSHAKE_TRAFFIC_SECRET`
   - `SERVER_HANDSHAKE_TRAFFIC_SECRET`
   - `CLIENT_TRAFFIC_SECRET_0`
   - `SERVER_TRAFFIC_SECRET_0`
3. 在 `tests/TlsQuicHandshakeTest.cpp` 新增单元测试，验证 client/server 双方在 1-RTT 与 0-RTT 握手时回调的 `label`、`client_random`（32 字节且双端一致）及 `secret` 长度（32/48 字节）正确。

> 注：NSS Key Log 格式写入文件（`<LABEL> <hex(client_random)> <hex(secret)>\n` + flush）放在 `tests/interop/InteropCommon.cpp` 的回调实现里，不在 `fiber_lib` 中做文件 I/O 或读环境变量。

#### Step 1.2：实现 `tests/interop/` 双模 Server & Client

**CMake 接入**：
- 在根目录 [CMakeLists.txt](../CMakeLists.txt) 增加：
  ```cmake
  option(FIBER_BUILD_QUIC_INTEROP "Build quic-interop-runner endpoint binaries under tests/interop/" OFF)
  if (FIBER_BUILD_QUIC_INTEROP)
      add_subdirectory(tests/interop)
  endif()
  ```
- `tests/interop/CMakeLists.txt` 构建两个可执行文件：`fiber_quic_interop_server`、`fiber_quic_interop_client`，仅链接 `fiber_lib`（和 `fiber_link_runtime_allocator`）。

**`InteropServer.cpp` 关键行为**：
- CLI 参数：`--bind`（默认 `[::]:443` 双栈或指定地址）、`--www`（默认 `/www`）、`--cert`（`/certs/cert.pem`）、`--key`（`/certs/priv.key`）、`--mode`（`hq-interop` | `h3`）、`--retry`、`--enable-0rtt`、`--versions`（`v1` | `v2` | `v1,v2`）、`--keylog`（来自 `SSLKEYLOGFILE`）。
- 共享一个 `tls::TlsTicketService`（随机 32 字节 key 或指定 key），开启 `ticket_service` 与按需 `enable_early_data`（支撑 `resumption` 与 `zerortt`）。
- **`hq-interop` 模式**：
  - 使用 `QuicUdpEndpoint` + 自定义轻量 `HqServerConnection`（每连接嵌入 `QuicConnection`，ALPN 固定 `"hq-interop"`）；
  - 收到对端双向流后 spawn 协程：读取直到 `\r\n`（兼容 `\n`），解析 `GET /<path>`，防止 `..` 路径穿越，分块（如 16 KiB）读取 `/www/<path>` 并 `write_all(..., fin=true)`，最后一块带 FIN；
  - 合理设置接收/发送流控窗口（默认 64 MiB 连接窗口、16 MiB 流窗口，`max_peer_bidirectional_streams >= 1024`，避免在 `multiplexing` 和 `goodput` 中因窗口过小成为瓶颈）。
- **`h3` 模式**：
  - 直接复用 `fiber::http::Server` + `fiber::http::Http3Endpoint`（参考 [example/http3_benchmark_server.cpp](../example/http3_benchmark_server.cpp)），注册静态文件 handler（支持 `GET` / `HEAD`，返回 `200` + `Content-Length` + 文件流，不存在返回 `404`）。

**`InteropClient.cpp` 关键行为**：
- CLI 参数：`--download-dir`（默认 `/downloads`）、`--mode`（`hq-interop` | `h3`）、`--versions`、`--resumption`、`--zerortt`、`--key-update`、`--cipher`、`--keylog`、`--insecure`（QIR 自签证书默认 `--insecure` 或加载 `/certs/ca.pem` 视测试约定而定；官方 QIR 客户端通常跳过 CA 或加载测试 CA，需支持两者，默认信任系统根+可选 `--ca` / `--insecure`）、以及位置参数 `<url1> <url2> ...`。
- URL 解析：解析 `https://<host>[:<port>]/<path>`，调用 `fiber::dns` 或 `getaddrinfo` 解析目标 IP（支持 IPv4 与 IPv6，自动匹配本地 socket 协议族 `0.0.0.0:0` 或 `[::]:0`）。
- **核心请求模式**：
  - 普通用例（`handshake / transfer / multiplexing / http3 / ...`）：同一目标 `host:port` 复用同一条连接并发发起所有 URL 请求（`multiplexing` 会在单连接上发数百个并发请求），每个文件流式写入 `/downloads/<filename>` 并校验无截断；
  - `resumption` 用例：QIR 会传入 2 个及以上 URL。先用第 1 个 URL 建连下载并等待收到 `NewSessionTicket`（`on_new_tls_session`）后关闭连接；再用缓存的 `TlsSessionState` 建立第 2 条 1-RTT 连接下载剩余 URL；
  - `zerortt` 用例：同上先建连拿到 `TlsSessionState` + `remembered_peer_transport`（及可选 `NEW_TOKEN`）并关闭；第 2 条连接开启 `enable_early_data = true`，且对 `hq-interop` 双向流使用 `QuicStreamEarlyDataMode::ReplaySafe` 在握手完成前立即发送 `GET /...\r\n`（0-RTT early data）。
- 退出码：全部文件成功下载并落盘返回 `0`，任一超时/传输失败返回非 `0`。

#### Step 1.3：`Dockerfile` 与 `run_endpoint.sh`

- `tests/interop/Dockerfile`：
  - Stage 1（`ubuntu:24.04`）：复用根目录 [Dockerfile](../Dockerfile) 的工具链安装（`g++`、`ninja-build`、`cmake>=4.1`），配置 `-DFIBER_BUILD_QUIC_INTEROP=ON -DFIBER_BUILD_TESTS=OFF -DFIBER_BUILD_APPS=OFF -DFIBER_BUILD_EXAMPLES=OFF`，仅编译 `fiber_quic_interop_server` 和 `fiber_quic_interop_client`；
  - Stage 2（`martenseemann/quic-network-simulator-endpoint:latest`）：拷贝二进制到 `/usr/local/bin/`，创建 `/www /downloads /certs /logs`，拷贝 `run_endpoint.sh` 为 `ENTRYPOINT`。
- `tests/interop/run_endpoint.sh`：
  - 仅在检测到 ns-3 网段（`193.167.(0|100).`）时执行 `/setup.sh` 与 `/wait-for-it.sh sim:57832 -s -t 15`（同时兼容直连 Docker 调试）；
  - 区分 `ROLE=server` / `ROLE=client` 各自维护 `SUPPORTED_TESTS` 白名单，未命中立即 `exit 127`；
  - 正确消费 `TESTCASE` / `TESTCASE_SERVER` / `TESTCASE_CLIENT`、`REQUESTS`、`SSLKEYLOGFILE`、`SERVER_PARAMS`、`CLIENT_PARAMS`。

**Phase 1 验收**：
1. 本机 CMake 编译与单测通过：`cmake -S . -B build -DFIBER_BUILD_QUIC_INTEROP=ON && cmake --build build --target fiber_quic_interop_server fiber_quic_interop_client fiber_tests && ctest --test-dir build -R 'TlsQuic|Quic|Http3|ssl_free'`；
2. `./run_tidy.sh` 零警告；
3. `docker build -t fiber-quic-interop:latest -f tests/interop/Dockerfile .` 成功；
4. 在 `temp/quic-interop-runner` 注册 `fiber` 后自测通过：
   ```bash
   python3 run.py -d -s fiber -c fiber -t handshake,transfer,retry,resumption,zerortt,v2,http3,ecn
   ```

---

### Phase 2：补齐 `keyupdate`、`chacha20`、`ipv6` 并完成主流对端矩阵联调

#### Step 2.1：主动 Key Update API（支撑 `keyupdate` 场景）
- 在 [include/fiber/quic/QuicConnection.h](../include/fiber/quic/QuicConnection.h) 增加公开方法：
  ```cpp
  [[nodiscard]] common::IoResult<void> request_key_update() noexcept;
  ```
- 实现逻辑复用 [QuicConnection.cpp](../src/quic/QuicConnection.cpp#L1354) 的安全门禁（`handshake_confirmed && current_write_acked && next_application_keys_ready()` 且满足退避窗口）；若暂未满足则置位 `pending_key_update_ = true`，在后续收到当前代 ACK 后的下一次 `prepare_application_packet_encryption()` 中自动触发切换。
- 补单测到 `tests/QuicConnectionTest.cpp`，并在 `InteropClient.cpp` 的 `--key-update` 模式下（在首包确认后/传输中）触发至少 1 次主动 Key Update。

#### Step 2.2：TLS 1.3 套件偏好覆盖（支撑客户端 `chacha20` 场景）
- 在 [include/fiber/tls/TlsConfig.h](../include/fiber/tls/TlsConfig.h) `TlsClientConfig`（及 `net::TlsClientParam`）增加可选字段：
  ```cpp
  std::span<const TlsCipherSuiteId> cipher_suites{}; // empty = engine default preference
  ```
- [src/tls/handshake/TlsClientHandshakeShared.cpp](../src/tls/handshake/TlsClientHandshakeShared.cpp#L49) 与 `Tls13ClientHandshake.cpp` 在 `cipher_suites` 非空时仅发送并校验该列表中的合法套件（空则完全沿用现有 `tls_effective_suite_order()`）。
- 补单测到 `tests/TlsQuicHandshakeTest.cpp`，验证仅配置 `TlsChacha20Poly1305Sha256` 时协商结果必为 `0x1303`。

#### Step 2.3：IPv6 双栈与版本策略核验
- 验证 `InteropServer` 绑定 `[::]:443`（`IPV6_V6ONLY=0`）时同时接住 IPv4 与 IPv6 连接，或在 `ipv6` 场景下正确绑定 `[::]`；
- 验证 `InteropClient` 遇到 `server6` / IPv6 AAAA 记录时正确以 IPv6 socket 建连；
- 验证 `v2` 场景下同时覆盖 RFC 9368 兼容版本协商（从 v1 升级 v2）与直接 v2 建连，符合官方 QIR `v2` 判定规则（要求观察到 v1 Initial -> Server 兼容升级到 v2，或客户端按 QIR 约定发起 v1 并允许升级 v2，需按官方 `testcases.py` 中的 `TestCaseV2` 源码逐条核对）。

#### Step 2.4：跨实现对抗矩阵联调
执行首批对抗（覆盖 5 个代表性实现：C / Rust / Go / Nginx）：
```bash
# fiber 作为 Server
python3 run.py -s fiber -c ngtcp2,picoquic,quiche,quic-go \
  -t handshake,transfer,longrtt,multiplexing,retry,resumption,zerortt,http3,v2,chacha20,keyupdate,ecn,amplificationlimit,handshakeloss,transferloss,handshakecorruption,transfercorruption,blackhole,ipv6,rebind-port,rebind-addr,goodput,crosstraffic \
  -j temp/interop-server.json -m -f

# fiber 作为 Client
python3 run.py -c fiber -s ngtcp2,picoquic,quiche,quic-go,nginx \
  -t handshake,transfer,longrtt,multiplexing,retry,resumption,zerortt,http3,v2,chacha20,keyupdate,ecn,amplificationlimit,handshakeloss,transferloss,handshakecorruption,transfercorruption,blackhole,ipv6,goodput,crosstraffic \
  -j temp/interop-client.json -m -f
```

**Phase 2 验收**：
- 逐项排查所有非 `PASS` 项，将协议 bug 修复并沉淀为 `tests/Quic*Test.cpp` / `tests/Http3*Test.cpp` 确定性单元测试；
- 产出第一版互操作报告（写入 `feature/quic_interop_runner_report.md`）。

---

### Phase 3：专项迁移能力补齐（可选增强）

针对 Phase 2 中暂未支持的 `connectionmigration` 与客户端侧 `rebind-*`：

1. **服务端 `preferred_address`（RFC 9000 §9.6）**：
   - `QuicTransportParamsCodec` 已支持编解码 `preferred_address`（[QuicTransportParamsCodec.cpp](../src/quic/QuicTransportParamsCodec.cpp#L46)）；
   - 需在 `QuicUdpEndpoint` 或 `InteropServer` 支持在副端口（如 `4433`）协同接收并路由到同连接，并在 `ServerAdmissionOptions` 透出 `preferred_address` 参数。
2. **客户端主动迁移（Active Migration）**：
   - 在客户端增加切换本地 socket/端口 + 轮换到未使用远端 CID + 发送 `PATH_CHALLENGE` 完成路径验证后切主路径的能力；
   - 接入 `InteropClient` 响应 `connectionmigration`（含主动迁移与遵循服务端 `preferred_address` 迁移）。

> 注：Phase 3 属于协议层功能扩展，建议在 Phase 2 主流矩阵稳定、所有基础协议 bug 清零后再单独开 PR 实施。

---

### Phase 4：工程化脚本与持续回归

1. 新增 `scripts/run_quic_interop.sh`：
   - 自动检测 `docker` / `tshark` 版本与 `temp/quic-interop-runner`；
   - 支持 `--build`（重建镜像）、`--role server|client|both`、`--peers ...`、`--tests ...`、`--out-dir temp/interop-results/<timestamp>`；
   - 自动向 `implementations_quic.json` 注入/更新 `fiber` 条目并保留结果 JSON/Markdown 与失败 pcap 索引。
2. 形成回归基线：在改动 `src/quic/`、`src/tls/`、`src/http/*Http3*` 的重大重构前/后跑一遍精简烟测矩阵（`-s fiber -c ngtcp2,picoquic` + `-c fiber -s ngtcp2,nginx`，核心 10 场景，约 3~5 分钟）。

---

## 5. 官方 QIR 24 场景分阶段支持规划表

| # | 场景名 | Server (`-s fiber`) | Client (`-c fiber`) | 关键注意事项 |
|---|---|---|---|---|
| 1 | `handshake` | Phase 1 | Phase 1 | `hq-interop`，小文件握手 |
| 2 | `transfer` | Phase 1 | Phase 1 | 大文件传输，检查窗口与吞吐 |
| 3 | `longrtt` | Phase 1 | Phase 1 | 高 RTT（750ms），检查 handshake timeout 与 PTO |
| 4 | `multiplexing` | Phase 1 | Phase 1 | 单连接数百并发流，注意 `initial_max_streams_bidi` 与流控 |
| 5 | `retry` | Phase 1 | Phase 1 | Server 启用 `--retry`，Client 验证 Retry 处理 |
| 6 | `resumption` | Phase 1 | Phase 1 | 需要 `TlsTicketService` + `SSLKEYLOGFILE` + Client 两段连接 |
| 7 | `zerortt` | Phase 1 | Phase 1 | 需要 `enable_early_data` + `ReplaySafe` 流 + `CLIENT_EARLY_TRAFFIC_SECRET` |
| 8 | `http3` | Phase 1 | Phase 1 | 切换 ALPN `"h3"`，走 `Http3Endpoint` / `Http3Client` |
| 9 | `ecn` | Phase 1 | Phase 1 | 本项目已默认 ECT(0) 探测，需验证 `ACK_ECN` 计数与 CE 处理 |
| 10 | `amplificationlimit` | Phase 1 | Phase 1 | Server 3x 抗放大（验证大证书链场景） |
| 11 | `handshakeloss` | Phase 1 | Phase 1 | 握手期高丢包，验证 Initial/Handshake 重传与 coalescing |
| 12 | `transferloss` | Phase 1 | Phase 1 | 传输期丢包，验证 CUBIC/RACK/PTO |
| 13 | `handshakecorruption` | Phase 1 | Phase 1 | 握手期包损坏丢弃与重传 |
| 14 | `transfercorruption` | Phase 1 | Phase 1 | 传输期包损坏丢弃与重传 |
| 15 | `blackhole` | Phase 1 | Phase 1 | 短暂黑洞恢复，验证 PTO 退避与 idle timeout |
| 16 | `goodput` | Phase 1 | Phase 1 | 10Mbps 链路吞吐测量 |
| 17 | `crosstraffic` | Phase 1 | Phase 1 | 与 TCP 竞争链路公平性 |
| 18 | `v2` | Phase 2 | Phase 2 | 需核对 QIR `TestCaseV2` 具体判定（RFC 9368 兼容升级 v1->v2） |
| 19 | `chacha20` | Phase 1 | Phase 2 | Server 原生支持；Client 需 Step 2.2 套件过滤 |
| 20 | `keyupdate` | Phase 1 | Phase 2 | Server 原生支持被动更新；Client 需 Step 2.1 `request_key_update()` |
| 21 | `ipv6` | Phase 2 | Phase 2 | 验证 `[::]:443` 双栈监听与 IPv6 客户端解析 |
| 22 | `rebind-port` | Phase 2 | Phase 2 | 仿真器改写客户端源端口（Server 被动验证新路径） |
| 23 | `rebind-addr` | Phase 2 | Phase 2 | 仿真器改写客户端源 IP+端口（Server 被动验证新路径） |
| 24 | `connectionmigration` | Phase 3 | Phase 3 | 需服务端 `preferred_address` 与客户端主动迁移支持 |

---

## 6. 已知坑位与防错清单

1. **退出码 `127` 约定**：白名单外未实现用例必须以 `exit 127` 退出；任何非 `0` 非 `127` 都会被 QIR 记为 `FAIL`。
2. **`v2` 用例不是“强行只用 v2 握手”**：官方 QIR 的 `v2` 用例专门测试 **RFC 9368 兼容版本协商**（Client 以 v1 发 Initial 且携带 `version_information` 声明支持 v2，Server 兼容升级到 v2）。实现 `run_endpoint.sh` 前必须直接阅读 `temp/quic-interop-runner/testcases.py` 中的 `TestCaseV2` 判定条件，避免误配。
3. **不要在服务端默认开高频主动 Key Update**：`tshark` 解密某些迁移/重绑 pcap 时，若服务端在非 `keyupdate` 用例中中途翻相，可能导致 Wireshark 密钥链失步误判失败；服务端保持默认大阈值 + 被动响应即可。
4. **客户端 `resumption` / `zerortt` 不要急着关连接**：握手完成后 Server 的 `NewSessionTicket` 和 `NEW_TOKEN` 在 post-handshake CRYPTO / 1-RTT 帧到达，客户端第一个连接下载完文件后需短等 NST 到齐（或设合理超时如 1s）再断开重连，否则会退化成 full handshake 导致判失败。
5. **保持 `check_ssl_free.sh` 与 `clang-tidy` 绿灯**：
   - `tests/interop/` 若包含在 `compile_commands.json` 中，需遵循仓库命名与 `noexcept` 风格，避免引入 clang-tidy 警告；
   - `SSLKEYLOGFILE` 回调完全走自研 `fiber::tls`，绝不引入 OpenSSL/BoringSSL `SSL*`。
6. **容器构建网络与依赖缓存**：`CMakeLists.txt` 会通过 `FetchContent` 拉取 BoringSSL，Dockerfile 构建时可利用 BuildKit 缓存挂载或预拷贝 `temp/_deps` 加速重复构建（但 `.dockerignore` 需排除无关大目录如 `build/`、`temp/quicX`、`temp/nginx-*`）。

---

## 7. 执行与验证命令速查

```bash
# 1. 本地编译 interop 二进制并跑单元门禁
cmake -S . -B build -DFIBER_BUILD_QUIC_INTEROP=ON
cmake --build build --target fiber_quic_interop_server fiber_quic_interop_client fiber_tests -j"$(nproc)"
ctest --test-dir build -R 'TlsQuic|Quic|Http3|ssl_free' --output-on-failure
./format_code.sh
./run_tidy.sh

# 2. 构建 QIR 镜像
docker build -t fiber-quic-interop:latest -f tests/interop/Dockerfile .

# 3. 跑官方 quic-interop-runner（在 temp/quic-interop-runner 目录下）
.venv/bin/python3 run.py -d -s fiber -c fiber -t handshake,transfer,retry,resumption,zerortt,http3,ecn
.venv/bin/python3 run.py -s fiber -c ngtcp2,picoquic,quiche,quic-go -t handshake,transfer,http3,v2,keyupdate,chacha20 -j server.json -m -f
.venv/bin/python3 run.py -c fiber -s ngtcp2,picoquic,quiche,quic-go,nginx -t handshake,transfer,http3,v2,keyupdate,chacha20 -j client.json -m -f
```
