# Fiber Gateway (`lite_nginx`) vs OpenResty 1.31.9.1 全协议多报文性能压测方案

- 文档状态：设计完成，已完成 WSL2 纯内核 `lo`（规避 `loopback0` 劫持）全量压测（Tier 0–Tier 5，见 [`feature/openresty_benchmark_report_20261206.md`](openresty_benchmark_report_20261206.md)）与首轮摸底（见 [`feature/openresty_h1_h2_h3_quick_recon_report.md`](openresty_h1_h2_h3_quick_recon_report.md)）
- 制定日期：2026-12-05
- 被测对象：`apps/lite_nginx`（基于 `fiber_lib` 全栈自研 C++23 协程网络栈）
- 对比基线：**OpenResty 1.31.9.1**（2026-11-23 发布，Nginx 1.31.9 核心 + LuaJIT `v2.1-20261117`，启用 `--with-http_v3_module`）
- 前序参考：[`feature/all_benchmark_8.md`](all_benchmark_8.md)、[`feature/all_benchmark_6.md`](all_benchmark_6.md)、[`feature/all_benchmark_4.md`](all_benchmark_4.md)、[`feature/lite_nginx_nginx_single_host_benchmark_plan.md`](lite_nginx_nginx_single_host_benchmark_plan.md)、[`feature/lite_nginx_nginx_single_host_http3_benchmark_plan.md`](lite_nginx_nginx_single_host_http3_benchmark_plan.md)

---

## 1. 重设计动机与目标

### 1.1 为什么需要重新设计压测方案

仓库历史全协议压测（`all_benchmark_2` 至 `all_benchmark_8`）已完成阶段性目标，但继续沿用旧方案存在四类结构性不足：

1. **旧 OpenResty 版本过旧且缺失 HTTP/3**：旧矩阵使用 OpenResty `1.25.3.2`（Nginx 1.25.3 + OpenSSL 1.1.1w），不支持 HTTP/3，导致 H3 只能与独立 Nginx 对比。最新正式版 **OpenResty 1.31.9.1** 已升级至 **Nginx 1.31.9** 核心，可在同一套 OpenResty 二进制内原生覆盖 **HTTP/1.1 + HTTP/2 + HTTP/3**，首次实现全协议同源对比。
2. **协议与报文尺寸覆盖不完整**：
   - 缺少 **HTTP/1.1 over TLS（H1s）**，无法把“TLS 1.3 记录层成本”与“HTTP/2 帧调度/多路复用成本”解耦；
   - 下行仅覆盖 `1 KiB / 64 KiB / 1 MiB` 三档，上行仅测 `POST echo 1 MiB`，漏掉了极小包固定税（`0 B / 64 B`）、单页/单 TLS record 边界（`4 KiB / 16 KiB`）、流控窗口/socket buffer 跨越边界（`256 KiB`）、超大流式背压（`4 MiB`）以及小/中等体量 POST（`1 KiB / 64 KiB`）与纯上行丢弃（`POST discard`）。
3. **历史实验暴露的方法论陷阱尚未在统一方案中固化修复**：
   - `proxy_request_buffering` 不对称（`#4 §3.1` 证明默认请求体落盘会放大 POST 差距近一倍）；
   - HTTP/3 仅用 4 个客户端源端口引发 `SO_REUSEPORT` worker 抽奖偏斜（`#4 §4.3`、`#6 §7.5`）；
   - `http3_benchmark_client` 与 `lite_nginx` 共享 `fiber_lib` 协议栈，缺少第三方独立 H3 压测客户端的交叉背书；
   - 密码库差异（OpenSSL vs BoringSSL）与套件偏好漂移（`#6 §7.1`）易被误读为协议栈差异；
   - 监听端口 `38080/38443` 落入临时端口段引发 `EADDRINUSE`（`#6 §5.5`）；
   - `temp/_deps` 与 Debug/ASan 共享引发 BoringSSL `-O0` 污染（`#6 §7.1`）；
   - WSL2 `CLOCK_REALTIME` 回拨污染 `wrk` 统计（`#4 §2.1`）。
4. **缺少无协调遗漏（Coordinated Omission）尾延迟与 OpenResty 特色脚本路径对比**：仅测闭环打满（closed-loop saturation）无法反映生产稳态 P99/P999 延迟，也未对比 `lite_nginx` 协程脚本引擎与 OpenResty LuaJIT 的可编程网关开销。

### 1.2 核心目标与结论边界

本方案建立一套**统一、公平、可复现、可归因**的对比基准，达成以下目标：

- 在统一硬件、统一配置、统一上游、统一压测客户端下，全面对比 `lite_nginx` 与 **OpenResty 1.31.9.1** 在 **H1c / H1s / H2 / H3** 四条协议路径上的吞吐、延迟分布、CPU 效率与内存水位；
- 沿完整报文尺寸阶梯（`64 B` 至 `4 MiB` GET，以及 `1 KiB / 64 KiB / 1 MiB` POST echo & discard），绘制吞吐—报文大小曲线与延迟—报文大小曲线，定位协议固定开销区、流控/帧边界区与加解密/带宽上限区；
- 通过分层消融（OpenSSL vs BoringSSL、流式 vs 缓冲、GSO、QUIC pacing、allocator、连接池 steal）将总差距拆解为可定位、可优化的工程因子；
- 独立评估两者的可编程网关脚本能力（`lite_nginx` JS-like 协程 VM vs OpenResty LuaJIT）。

**结论边界（强制写入报告抬头）**：

| 部署模式 | 可信结论 | 不可信结论 |
|---|---|---|
| **模式 A：三机物理隔离（正式发布口径）** | 绝对吞吐/带宽、真实 NIC/TCP/UDP 尾延迟、配对比值、单核效率与容量评估 | 广域网高丢包/高抖动公网表现（除非额外加网损仿真） |
| **模式 B：单机绑核 / WSL2（开发与回归口径）** | 同机、同 CPU 预算下的配对比值（`lite / OpenResty`）、CPU `µs/req`、系统调用/内存水位与版本间回归 | 生产环境绝对 RPS、真实网卡带宽上限、跨机连接扩展性（WSL2 的 Hyper-V IPI、空闲页上报与 `rmem_max=208 KiB` 会放大特定开销） |

---

## 2. 测试架构与部署拓扑

```mermaid
flowchart LR
    LG["Load Generator\nH1c/H1s/H2: h2load (+ wrk 对照)\nH3 主校验: h2load(ngtcp2+nghttp3)\nH3 补充: http3_benchmark_client"]
    SUT["SUT（顺序独占同一端口）\n18080/tcp (H1c)\n18443/tcp (H1s, H2)\n18443/udp (H3/QUIC)\nA: lite_nginx  |  B: OpenResty 1.31.9.1"]
    BE["公共 HTTP/1.1 Keep-Alive Backend\n19001/tcp (http_benchmark_backend)\n静态预填充零分配缓冲"]
    MON["监控与采集器\ncgroup v2 /proc stat / nstat / ss / clockwatch"]

    LG -->|"H1c / H1s / H2 / H3"| SUT
    SUT -->|"HTTP/1.1 Keep-Alive Pool (256)"| BE
    MON -.->|"采集 CPU/RSS/UDP drop/时钟"| SUT
    MON -.->|"监控容量余量"| BE
```

### 2.1 端口规划（彻底避开 Linux 临时端口段）

所有监听端口必须严格低于 `net.ipv4.ip_local_port_range` 下限（常见默认 `32768`，当前开发机为 `44620..48715`），且两款被测代理**顺序运行、独占完全相同的地址与端口**，消除端口差异和临时端口 `TIME_WAIT` 竞态：

| 角色 | 协议 | 监听地址 | 说明 |
|---|---|---|---|
| SUT（`lite_nginx` / `OpenResty` 轮流占用） | HTTP/1.1 明文 | `127.0.0.1:18080`（多机为 `<SUT_IP>:18080`） | 仅 TCP |
| SUT（`lite_nginx` / `OpenResty` 轮流占用） | HTTPS (H1s / H2) + H3 | `127.0.0.1:18443`（多机为 `<SUT_IP>:18443`） | TCP + UDP 同端口 |
| 公共 Backend | HTTP/1.1 明文 | `127.0.0.1:19001`（多机为 `<BE_IP>:19001`） | 整批配对期间常驻不重启 |

> 每次启动 SUT 前必须执行 TCP + UDP `bind()` 预探，并确认上一轮进程已完全退出且无残留监听套接字。

### 2.2 硬件隔离与绑核策略

#### 模式 A：三机独立裸机 Linux（正式对外发布推荐）

- **Loadgen / SUT / Backend** 分别位于 3 台同构物理机，直连或同交换机 25GbE+ 网络，关闭节能调频（CPU governor=`performance`）、固定 IRQ 亲和性；
- 统一系统参数（仅在专用测试机调整并完整记录）：
  - `net.core.rmem_max = 16777216`、`net.core.wmem_max = 16777216`
  - `net.core.somaxconn = 65535`、`net.ipv4.tcp_max_syn_backlog = 65535`
  - `ulimit -n >= 65536`
- SUT 配置 `worker_processes = 4`（固定绑定 4 个独立物理核，不含超线程 sibling），同时额外保留 1 核给 `lite_nginx` 的 accept loop / OpenResty master（或统一纳入 cgroup v2 `CPUQuota=400%` 预算，见下节）。

#### 模式 B：单机开发机（以当前 20 vCPU / 31 GiB Linux/WSL2 为例）

在无法使用多机时，沿用严格核隔离 + 避开 SMT sibling（本机 sibling 为 `0-1, 2-3, ..., 18-19`）与 cgroup v2 记账：

| 角色 | 推荐 vCPU（仅用偶数核避让 SMT） | cgroup CPU 预算 | 进程/线程配置 |
|---|---:|---:|---|
| **SUT（被测代理）** | `0,2,4,6`（4 核；若 Backend/Loadgen 偏紧可降为 `0,2,4` + `200%`） | `CPUQuota=400%`（或 `200%`） | `worker_processes = 4`（或 `2`） |
| **Load Generator** | `8,10,12,14` | 不限额（需监控 CPU < 85%） | H1/H2: 4–6 线程；H3: 见 §5.3 |
| **公共 Backend** | `16`（大报文可扩至 `16,18` 奇数避让受限时另设监控核） | 不限额（门禁：CPU < 50%） | `http_benchmark_backend` 2–4 worker |
| **监控与看门狗** | `18`（或低开销 `19`） | 不限额 | 采集脚本与 `clockwatch` |

> **公平性硬规则（`accept loop` 成本归集）**：`lite_nginx` 在 `worker_processes=N` 时实际存在 `1 个 accept loop + N 个 worker loop`（参见 `apps/lite_nginx/src/runtime/ServerLauncher.cpp`），而 OpenResty 为 `1 个 master + N 个 worker`。因此必须通过 transient `systemd-run` 将**整个服务进程树**放入同一个 cgroup v2（OpenResty 必须带 `-g "daemon off;"`），以统一 `CPUQuota` 和 `cpu.stat` 统计总 CPU 消耗，严禁漏算 `lite_nginx` 的 accept loop 或 OpenResty 的 master/timer 开销。

---

## 3. 构建规范与对比基线设计

### 3.1 `lite_nginx` 构建规范（严禁依赖污染）

吸取 `#6 §7.1` 共享 `temp/_deps` 被 Debug 构建污染成 `-O0` 的教训，压测构建必须使用**完全独立的构建目录和依赖目录**：

```bash
cmake -S . -B build-bench-openresty -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_C_COMPILER=clang \
  -DCMAKE_CXX_COMPILER=clang++ \
  -DFIBER_DEPS_DIR="$PWD/temp/bench-openresty-deps" \
  -DFIBER_BUILD_APPS=ON \
  -DFIBER_BUILD_EXAMPLES=ON \
  -DFIBER_BUILD_TESTS=OFF \
  -DFIBER_ENABLE_LTO=ON \
  -DFIBER_USE_LIBCXX=ON \
  -DFIBER_USE_JEMALLOC=OFF \
  -DFIBER_ENABLE_UDP_GSO=ON
cmake --build build-bench-openresty \
  --target fiber_app_lite_nginx http_benchmark_backend http3_benchmark_client -j
```

构建后强制核验：
1. `CMAKE_BUILD_TYPE=Release`、`FIBER_ENABLE_LTO=ON`；
2. `temp/bench-openresty-deps/boringssl-build` 的编译参数包含 `-O3 -DNDEBUG`（无 `-O0`）；
3. `quic_qlog_dir` 未配置，确保数据面零 QLog 写入开销；
4. 如需 GSO-off 等价基线，额外构建独立目录 `build-bench-openresty-nogso`（`-DFIBER_ENABLE_UDP_GSO=OFF`），并记录所有二进制的 SHA-256。

### 3.2 最新版本 OpenResty 1.31.9.1 双基线构建方案

OpenResty 1.31.9.1 基于 Nginx 1.31.9，原生支持 `--with-http_v3_module`，但需要支持 QUIC API 的 TLS 库。为了同时兼顾“**生产真实形态对比**”与“**纯协议栈公平归因**”，方案定义两条 OpenResty 基线：

#### 基线 A（主对照）：`OR-OpenSSL`（OpenResty 1.31.9.1 + OpenSSL 3.5+）

- **定位**：代表 OpenResty 1.31.9.1 官方推荐的生产形态，保留完整 LuaJIT 2.1、`ngx_lua`、`lua-resty-openssl` 与 TLS ClientHello Lua API 兼容性，同时通过 OpenSSL 3.5.x 原生 QUIC 支持开启 `--with-http_v3_module`。
- **推荐构建命令**（安装至 `temp/openresty-1.31.9.1-openssl/`，与 `lite_nginx` 使用同一编译器）：

```bash
# 源码归档下载到 temp/src/ 并做 SHA-256 校验：
#   openresty-1.31.9.1.tar.gz
#   openssl-3.5.x.tar.gz (最新 3.5.x 稳定版)
#   pcre2-10.4x.tar.gz
#   zlib-1.3.2.tar.gz（复用 scripts/prepare_zlib_reference.sh）
./configure \
  --prefix="$PWD/temp/openresty-1.31.9.1-openssl" \
  --with-cc="$CC" \
  --with-cc-opt="-O2" \
  --with-http_ssl_module \
  --with-http_v2_module \
  --with-http_v3_module \
  --with-openssl="$PWD/temp/src/openssl-3.5.x" \
  --with-pcre="$PWD/temp/src/pcre2-10.4x" \
  --with-pcre-jit \
  --with-zlib="$PWD/temp/zlib-reference/1.3.2" \
  --with-stream \
  --with-stream_ssl_module \
  --with-stream_ssl_preread_module
make -j"$(nproc)" && make install
```

#### 基线 B（消融对照，强烈推荐）：`OR-BoringSSL`（OpenResty 1.31.9.1 + 同源 BoringSSL）

- **定位**：剥离 OpenSSL 3.5 与 BoringSSL 在 AES-GCM / ChaCha20-Poly1305 汇编实现与 TLS 记录层上的密码学差异，用于在大报文（`64 KiB / 256 KiB / 1 MiB`）H1s/H2/H3 场景中精确回答“差距有多少来自协议栈本身、有多少来自密码库”。
- **构建要点**：直接链接 `temp/bench-openresty-deps/boringssl-src` 与 `boringssl-build`（与 `lite_nginx` 字节级同源 `libcrypto.a`），启用 `--with-http_v3_module`：

```bash
./configure \
  --prefix="$PWD/temp/openresty-1.31.9.1-boringssl" \
  --with-cc="$CC" \
  --with-cc-opt="-O2 -I$PWD/temp/bench-openresty-deps/boringssl-src/include" \
  --with-ld-opt="-L$PWD/temp/bench-openresty-deps/boringssl-build -Wl,--no-as-needed -lstdc++" \
  --with-http_ssl_module \
  --with-http_v2_module \
  --with-http_v3_module \
  --with-pcre="$PWD/temp/src/pcre2-10.4x" \
  --with-pcre-jit \
  --with-zlib="$PWD/temp/zlib-reference/1.3.2"
```

> 注：若个别 OpenResty 附带非测试模块在 BoringSSL 下编译冲突（如 `encrypted-session` 或特定 OpenSSL 3.x 私有 API），可在 `OR-BoringSSL` 消融构建中通过 `--without-*` 仅关闭冲突的非代理模块并在报告中明示；主对照 `OR-OpenSSL` 必须保持完整 OpenResty 模块集。

### 3.3 公共上游 Backend 扩展要求

当前 [`example/http_benchmark_backend.cpp`](../example/http_benchmark_backend.cpp) 已支持 `/bench/1k`、`/bench/64k`、`/bench/1m`、`/bench/echo`、`/bench/discard`。为支撑全报文大小梯度且保持零动态内存分配，执行本方案前需做最小扩展：

- 预分配一块 4 MiB 只读静态缓冲区 `kBody4m`（启动时确定性填充，如固定字节模式或伪随机可哈希模式，避免压缩误判或全零页优化假象）；
- 新增精确长度切片端点（直接返回 `kBody4m` 前 `N` 字节，0 拷贝、0 分配）：
  - `GET /bench/0`（`0 B`，200 + `Content-Length: 0`）
  - `GET /bench/64b`（`64 B`）
  - `GET /bench/1k`（`1,024 B`）
  - `GET /bench/4k`（`4,096 B`）
  - `GET /bench/16k`（`16,384 B`）
  - `GET /bench/64k`（`65,536 B`）
  - `GET /bench/256k`（`262,144 B`）
  - `GET /bench/1m`（`1,048,576 B`）
  - `GET /bench/4m`（`4,194,304 B`）
- 保留 `POST /bench/echo`（流式 64 KiB 块回写，支持任意请求体大小）与 `POST /bench/discard`（完整读取后返回 `204 No Content`）；
- **上游容量门禁**：正式开压前直压 `127.0.0.1:19001`，验证每个报文尺寸下 Backend 直压吞吐 **>= 2× 代理预估峰值**，且在代理全矩阵运行期间 Backend CPU 利用率 **< 50%**。若超过阈值，必须降低 SUT CPU 预算（如从 4 核降至 2 核），绝不使用受上游限制的数据排名。

---

## 4. 配置等价性与公平性规范

### 4.1 逐项等价参数表

| 配置项 | `lite_nginx` | OpenResty 1.31.9.1 | 公平性说明 |
|---|---|---|---|
| Worker 数 | `worker_processes 4;`（单机可降为 `2`） | `worker_processes 4;`（与左侧一致） | accept loop / master 均纳入同一 cgroup CPU 预算 |
| 监听端口 | `18080` (H1c) + `18443 ssl http3` (H1s/H2/H3) | `18080` + `18443 ssl` + `18443 quic reuseport` | 顺序执行，复用相同端口 |
| TLS 协议与证书 | TLS 1.3，同一 ECDSA P-256 证书（`cert.pem`/`key.pem`） | `ssl_protocols TLSv1.3;`，同一证书 | 预检核验双方实际协商的 Cipher Suite 完全一致 |
| TLS Session 缓存/Ticket | 默认配置（长连接稳态无影响；短连接项显式对齐关闭） | `ssl_session_cache off; ssl_session_tickets off;`（短连接项严格关闭） | 防止短连接测试混入 session resumption |
| HTTP/2 并发流 | 默认 `128`（`Http2Connection.h:94`） | `http2_max_concurrent_streams 128;` | 完全一致 |
| HTTP/3 并发流 | 默认 `128`（`QuicConnection.h:64`） | `http3_max_concurrent_streams 128;` | 完全一致 |
| HTTP/3 流缓冲 | 默认 `64 KiB`（`QuicConnection.h:59`） | `http3_stream_buffer_size 64k;` | 完全一致 |
| QPACK 动态表 | 默认 `0`（`Http3Protocol.h:43-44`） | 客户端强制 QPACK 动态表容量 `0` | 保证请求/响应 header 编码策略一致 |
| QUIC Retry / 0-RTT | 默认 `off` | `quic_retry off; ssl_early_data off;` | 避免握手路径差异 |
| QUIC UDP GSO | 主表 `ON`（同时提供 `OFF` 消融对照） | 主表 `quic_gso on;`（同时提供 `off` 消融对照） | 双方默认对齐开启最新生产能力，并保留关闭基线 |
| 上游协议与连接池 | HTTP/1.1，`keepalive_size 256;`，`steal auto;` | `proxy_http_version 1.1;`，`Connection "";`，`keepalive 256;`，`keepalive_requests 1000000;` | 不触发周期性上游建连 |
| 响应体缓冲 | `proxy_buffering off;` | `proxy_buffering off;` | 流式直透 |
| **请求体缓冲（关键！）** | 原生流式转发 | **主表：`proxy_request_buffering off;`**（另设 `on` 消融项） | 消除 `#4` 发现的磁盘落盘不对称 |
| 非测试特性 | `access_log off;`，无 `gzip`，无额外脚本 | `access_log off;`，`gzip off;`，`error_log ... error;` | 仅在 Tier 4 脚本专场启用脚本/Lua |
| 客户端最大请求体 | `client_max_body_size 16m;` | `client_max_body_size 16m;` | 覆盖 `4 MiB` 大报文 |

### 4.2 已知架构差异透明声明（不可暗改、必须明示）

1. **QUIC 连接级流控窗口**：`lite_nginx` 默认连接接收窗口较大，Nginx/OpenResty 按 `http3_max_concurrent_streams × http3_stream_buffer_size` 推导。预检阶段保存双方 `transport_parameters`，若大报文高并发下任一方触发连接级流控阻塞，须在报告中单列归因。
2. **QUIC Send Pacing**：`lite_nginx` 默认启用 pacing（`QuicPacer.h:13`，`max_burst_packets=10`，`timer_granularity=100µs`），而 OpenResty/Nginx QUIC 无内置 pacing。在低 RTT loopback 下 pacing 会对小包产生 `~30 µs` 额外延迟（`#4 §4.3`），因此主表保持产品默认行为，并在 Tier 5 提供 pacing 消融项。
3. **线程模型 vs 多进程模型**：`lite_nginx` 为单进程多线程（glibc 非主 arena 存在 `heap_trim` / `madvise` 缺页敏感性，见 `#4 §4.2`），OpenResty 为多进程单线程（主 arena `brk`）。主表使用各自默认构建（`lite_nginx` 默认 glibc），Tier 5 提供 `FIBER_USE_JEMALLOC=ON` 消融项以量化内存分配器影响。

---

## 5. 全协议与全报文大小测试矩阵

### 5.1 协议差分设计（四层递进）

```text
H1c (HTTP/1.1 明文)
  └── + TLS 1.3 ──▶ H1s (HTTP/1.1 over TLS)      [差分归因：纯 TLS 1.3 记录层与加密税]
                       └── + 帧/多路复用 ──▶ H2  [差分归因：HPACK + 流调度 + 写合并]
                                            └── 换 QUIC/UDP ──▶ H3 [差分归因：QUIC 传输 + QPACK + GSO/pacing]
```

### 5.2 报文大小梯度设计（覆盖协议与内核全部边界）

#### 下行 GET 梯度（8 档主梯度 + 1 档超大流式专项）

| 档位 | 大小 | 端点 | 命中关键技术边界 | 归属 |
|---|---:|---|---|---|
| **0 B** | 0 B | `GET /bench/0` | 零载荷底噪：纯请求行/头部解析、路由、连接池借还、协程/事件循环固定税 | 全矩阵 |
| **64 B** | 64 B | `GET /bench/64b` | 典型健康检查 / 极小 JSON 响应，验证小 body 路径是否触发额外分配或写拆分 | 核心 + 全矩阵 |
| **1 KiB** | 1,024 B | `GET /bench/1k` | 典型微服务 API；单 TLS record / 单 QUIC packet；直接衔接历史 `#2–#8` 基线 | 核心 + 全矩阵 |
| **4 KiB** | 4,096 B | `GET /bench/4k` | 标准 API 列表 / 单个 OS 内存页；跨 3–4 个 QUIC datagram，仍在单 TLS record 内 | 全矩阵 |
| **16 KiB** | 16,384 B | `GET /bench/16k` | **精确命中** TLS 1.3 单 record 明文上限（16 KiB）& H2 默认 `MAX_FRAME_SIZE`（16 KiB） | 核心 + 全矩阵 |
| **64 KiB** | 65,536 B | `GET /bench/64k` | **精确命中** H2 初始流窗口（65,535 B）& H3 `http3_stream_buffer_size`（64 KiB）；衔接历史基线 | 核心 + 全矩阵 |
| **256 KiB** | 262,144 B | `GET /bench/256k` | 跨多轮流控 `WINDOW_UPDATE`/`MAX_STREAM_DATA`，超出默认 208 KiB socket buffer | 全矩阵 |
| **1 MiB** | 1,048,576 B | `GET /bench/1m` | 大对象转发吞吐、TLS/QUIC 密码学密封带宽极限；衔接历史基线 | 核心 + 全矩阵 |
| **4 MiB** | 4,194,304 B | `GET /bench/4m` | 超大文件流式转发背压与 RSS 峰值稳定性（不出现线性内存堆积） | 大报文专项 |

#### 上行与双向 POST 梯度（5 档）

| 档位 | 方法与大小 | 端点 | 观测重点 | 归属 |
|---|---|---|---|---|
| **POST-ECHO-1K** | `POST` 1 KiB | `/bench/echo` | 典型 JSON/RPC 写入接口，小请求体双向开销 | 核心 + 全矩阵 |
| **POST-ECHO-64K** | `POST` 64 KiB | `/bench/echo` | 中等体量双向流控、帧交错与缓冲拷贝 | 核心 + 全矩阵 |
| **POST-ECHO-1M** | `POST` 1 MiB | `/bench/echo` | 大报文全双工流式转发；衔接历史 `#2–#8` 基线 | 核心 + 全矩阵 |
| **POST-DISCARD-64K** | `POST` 64 KiB → `204` | `/bench/discard` | 剥离下行回写，纯测上行请求体读取与上游转发 | 全矩阵 |
| **POST-DISCARD-1M** | `POST` 1 MiB → `204` | `/bench/discard` | 大报文纯上行吞吐与接收流控 | 全矩阵 |

> **执行粒度分级**：
> - **Quick / 回归核心集（8 场景 × 4 协议 = 32 格）**：GET `64 B / 1 KiB / 16 KiB / 64 KiB / 1 MiB` + POST echo `1 KiB / 64 KiB / 1 MiB`；
> - **Full / 正式报告全集（14 场景 × 4 协议 = 56 格）**：上述全部 9 档 GET + 5 档 POST。

### 5.3 压测工具选型与负载参数

#### 工具选型（单调时钟 + 第三方独立背书）

| 协议 | 主压测客户端 | 交叉校验客户端 | 选型理由 |
|---|---|---|---|
| **H1c** | `h2load --h1`（nghttp2 ≥ 1.65，单调时钟） | `wrk 4.2.0`（配 `clockwatch` 时钟守卫） | `h2load` 使用单调时钟免受 WSL2 时钟回拨影响，且同时支持 closed-loop 与 open-loop `--rps`；`wrk` 用于衔接历史 H1c 基线 |
| **H1s** | `h2load --h1`（HTTPS + TLS 1.3） | — | 同上，并可在 `-v` 下核验协商的 TLS 1.3 套件 |
| **H2** | `h2load --alpn-list=h2` | — | 业界标准 H2 压测器，统一指标口径 |
| **H3** | **第三方独立客户端：`h2load`（启用 `ngtcp2 + nghttp3`，`--alpn-list=h3`）** | 仓库自研 `http3_benchmark_client` | 消除“自家客户端压自家服务端”的同栈偏见；同时用 `http3_benchmark_client` 获取细粒度 QUIC 丢包/重传/JSON 诊断，**正式主表必须给出第三方客户端结果** |

#### 各协议稳态并发参数（Tier 1 峰值吞吐）

| 协议 | 默认稳态参数（4 worker SUT） | 单机低 `rmem_max`（208 KiB）保护参数 | 设计考量 |
|---|---|---|---|
| **H1c** | `h2load --h1 -t4 -c256`（或 `wrk -t4 -c256`） | 同左（`4 MiB` 降为 `-c64` 防内存膨胀） | 每 worker 64 条长连接，充分饱和且不触发上游池（256）触顶 |
| **H1s** | `h2load --h1 -t4 -c128`（大报文 `>=256K` 用 `-c64`） | 同左 | 平衡 TLS 吞吐与多连接并发 |
| **H2** | `h2load -t4 -c32 -m16`（总 512 并发流；`>=256K` 降为 `-c16 -m8`） | 同左 | 32 连接均匀覆盖 4 worker；避免超大报文 512 并发流挤爆单机内存 |
| **H3** | **`-t8 -c32 -m8`**（**至少 32 个独立 UDP 源端口**，或 `>= 4 × workers` 独立 socket） | **按容量发现确定 0 丢包最大并发档位**（如 `16–32` 独立源端口 × `m2..m4`），强制 `UdpRcvbufErrors == 0` | **根治 `SO_REUSEPORT` 抽奖**：每个连接绑定独立 UDP socket/源端口，确保全部 4 个 worker 100% 命中，并仍逐样本实测活跃 worker 数 |

> **关键实现检查（`http3_benchmark_client`）**：旧版 `--threads 4 --connections 16` 只有 4 个 UDP 源端口导致严重的 worker 抽奖偏斜（`#4 §4.3`）。使用 `http3_benchmark_client` 时，必须保证独立源端口数 `>= 4 × server_workers`（例如设置 `--threads 16 --connections 16` 或扩展 client 支持每连接独立 UDP 套接字）。

---

## 6. 六层测试执行体系（Tier 0 – Tier 6）

### Tier 0：前置功能、互操作与环境门禁（必须 100% 通过）

在任何计时压测前自动执行：
1. **构建与依赖核验**：记录 Git SHA、工作树 clean 状态、二进制 SHA-256、CMakeCache、BoringSSL `-O3` 校验、OpenResty `-V`；
2. **协议与载荷正确性核验**：使用支持 H3 的独立 `curl`（或 `ngtcp2` 客户端）分别通过 H1c、H1s、H2、H3 访问全部端点（`0B` 至 `4MiB` GET、`1K/64K/1M` POST echo & discard），断言：
   - 实际协商 HTTP 版本正确（`1.1` / `2` / `3`）；
   - 状态码、`Content-Length` 与响应体 **SHA-256** 字节级一致；
   - 双方协商的 **TLS 1.3 Cipher Suite 完全一致**（如均为 `TLS_AES_128_GCM_SHA256` 或无 AES-NI 机器上均为 `TLS_CHACHA20_POLY1305_SHA256`）；
   - 记录双方 QUIC `transport_parameters`；
3. **Backend 直压基线**：确认 Backend 直压容量 `>= 2×` 代理预期峰值；
4. **环境静默门禁**：压测前 10 秒整机空闲 CPU > 95%（开发机至少记录 loadavg 与后台进程 CPU），WSL2 启动 `clockwatch` 守护，确保无时钟回拨。

### Tier 1：稳态峰值吞吐矩阵（Closed-loop Saturation — 核心主表）

- **覆盖范围**：`H1c / H1s / H2 / H3` × 报文尺寸矩阵（§5.2）；
- **单次运行节奏**：`Warmup 5s` → `Measure 20s`（大报文或正式发布模式可提至 `Warmup 10s + Measure 30s`）→ `Drain <= 5s` → `Cooldown 5s`；
- **配对与样本数**：
  - 采用 **AB / BA 交替配对**（奇数轮 `lite_nginx -> OpenResty`，偶数轮 `OpenResty -> lite_nginx`），抵消温升降频与后台时间漂移；
  - 主矩阵每场景至少 **5 对样本**；若配对比值或 RPS 变异系数 `CV > 5%`，自动补测至 **9 对**；
- **输出指标**：中位数 RPS、配对比值（`lite / OpenResty`）、Goodput（MiB/s）、`p50 / p90 / p99`、总 CPU 消耗（`user + sys`）及 **`µs/req`**、活跃 worker 数、RSS 峰值、内核 TCP/UDP 错误计数。

### Tier 2：固定速率尾延迟曲线（Open-loop Fixed-RPS — 消除 Coordinated Omission）

闭环压测只反映满载排队延迟，生产网关更关心**稳态负载下的 P99/P999 尾延迟**：

- **代表场景**（4 协议 × 4 代表尺寸）：`GET 1 KiB`、`GET 64 KiB`、`POST echo 64 KiB`、`GET 1 MiB`；
- **负载点定义**：取 Tier 1 中两者的较低峰值作为共同容量基准 `R_common = min(RPS_lite, RPS_openresty)`，依次施加 **`30% / 50% / 70% / 85% × R_common`** 四个恒定到达速率（open-loop：`h2load --rps=<R>` / `http3_benchmark_client --mode rate --rps <R>`）；
- **达标门槛**：实际完成率必须在目标速率的 **99% – 101%** 范围内，否则标记欠发/过载并单独标注；
- **核心输出**：绘制 `Offered Load (% of R_common)` vs `p50 / p95 / p99 / p999 (ms)` 曲线，并对比同一固定 RPS 下的 **CPU 占用率（谁更省核）**。

### Tier 3：短连接与完整握手性能（Handshake & Connection Churn）

专门剥离 TLS 1.3 与 QUIC 建连成本（避免长连接下握手被摊薄）：

- **场景**：H1s、H2、H3 每连接仅发送 **1 个 `GET /bench/1k` 请求后关闭**；
- **公平约束**：双方均关闭 TLS session cache / session tickets / 0-RTT / QUIC Retry，确保 100% 触发完整 1-RTT（TLS 1.3 + QUIC）握手；
- **核心指标**：`connections/s`、handshake `p50 / p99`、端到端请求 `p50 / p99`、`CPU µs/handshake`、失败率。

### Tier 4：可编程网关路径对比（`lite_nginx` Script VM vs OpenResty LuaJIT）

OpenResty 区别于纯 Nginx 的核心价值在于可编程网关逻辑。本层独立于纯反代主表，专门对比两者的脚本热路径开销（覆盖 H1c / H2 / H3，报文为 `1 KiB`）：

| 场景 ID | 业务逻辑 | `lite_nginx` 实现 | OpenResty 1.31.9.1 实现 |
|---|---|---|---|
| **S1-LocalJSON** | 读取请求头 `X-Trace-Id` 与路径参数，构造 256 B JSON 直接返回 | `script_file` 内置协程脚本（`resp.sendJson`） | `content_by_lua_block` + `cjson.encode` |
| **S2-CanaryProxy** | 解析 `X-Canary` 头，条件注入 `X-Route` 头并 `proxy_pass` 到上游 `/bench/1k` | `script_file` + `backend.proxyPass(...)` | `access_by_lua_block` + `ngx.req.set_header` + `proxy_pass` |
| **S3-RuleSignProxy** | 对 URI/Header 执行 5 条关键词安全检查 + 计算请求摘要签名（SHA-256）注入上游头并 `proxy_pass` | `strings.contains` + `hash.sha256` + `backend.proxyPass(...)` | `string.find(..., true)` + `resty.sha256` + `proxy_pass` |

### Tier 5：单变量消融与深度归因（Ablation Matrix）

选取 3 个关键代表格（`GET 1 KiB`、`GET 64 KiB`、`POST echo 1 MiB`），每次仅改变 **1 个变量**（3 对配对样本），用于解释 Tier 1 主表差距的物理来源：

| 消融编号 | 变更变量 | 基线值 → 对照值 | 回答的工程问题 |
|---|---|---|---|
| **A1** | OpenResty 密码库 | `OR-OpenSSL 3.5+` → `OR-BoringSSL` | H1s/H2/H3 大报文差距有多少来自 OpenSSL vs BoringSSL 密码原语 |
| **A2** | OpenResty 请求体缓冲 | `proxy_request_buffering off` → 默认 `on` | 量化 OpenResty 开箱默认落盘 vs 调优流式的 POST 吞吐/P99 差异 |
| **A3** | H3 UDP GSO | 双方 `GSO ON` → 双方 `GSO OFF` | 量化 UDP GSO 在不同报文尺寸（1K / 64K / 1M）下的 CPU 与吞吐收益 |
| **A4** | `lite_nginx` QUIC Pacing | 默认 `pacing on` → `pacing off` | 量化 loopback / 内网极低 RTT 下 100µs pacing 定时器对小包的代价 |
| **A5** | `lite_nginx` 内存分配器 | 默认 `glibc` → `FIBER_USE_JEMALLOC=ON` | 量化 glibc 多线程 arena `heap_trim` 缺页（`#4 §4.2`）对大报文代理的影响 |
| **A6** | `lite_nginx` 上游池策略 | `steal auto` → `steal off` | 量化跨 worker loop 窃取空闲连接对多核代理的收益与开销 |

### Tier 6：稳定性、长稳内存与 QUIC 密钥预算门禁（Release 可选但建议执行）

- **15–30 分钟稳态 Soak**：在 `70% R_common` 下持续运行 H2 + H3 混合负载（包含 `1 KiB`、`64 KiB`、`1 MiB`），每 30 秒采样 SUT `memory.current`、`RSS`、打开 FD 数与 P99 延迟，要求稳态内存斜率趋近于 0、无 FD 泄漏；
- **QUIC AEAD 密钥预算守护**：按 RFC 9001 要求，客户端单条连接每代 1-RTT 密钥发送不超过 `1,000,000` 个包即主动发起 Key Update（或平滑轮换连接并在日志中标记），严禁超过加密安全包数上限。

---

## 7. 指标采集、数据有效性与统计规则

### 7.1 每轮强制采集清单

所有原始产物按只追加方式写入 `temp/openresty-benchmark-results/<YYYYMMDD-HHMMSS>-<git-sha>/`（严禁覆盖历史目录）：

1. **环境快照**：`uname -a`、`lscpu`、`free -h`、`sysctl`（`rmem_max/wmem_max/ip_local_port_range/somaxconn`）、`ulimit -n`、CPU governor、Git SHA 与 diff 状态、双方二进制 SHA-256、OpenResty `-V`、CMakeCache；
2. **压测客户端原始输出**：完整 stdout/stderr、逐请求延迟日志或 JSON 汇总；
3. **SUT 与 Backend 资源快照（前后差值）**：
   - cgroup v2：`cpu.stat`（`usage_usec`、`user_usec`、`system_usec`、`nr_throttled`、`throttled_usec`）、`memory.current`、`memory.peak`、`memory.events`；
   - 逐 worker 线程/进程 CPU：`/proc/<pid>/task/*/stat`（`lite_nginx` 排除主线程）或 `/proc/<worker_pid>/stat`（OpenResty），计算活跃 worker 数与负载标准差；
   - 缺页与上下文切换：`minflt`、`majflt`、voluntary/nonvoluntary context switches；
4. **内核网络与错误日志**：
   - 运行前后 `/proc/net/snmp` 与 `nstat` 差值，重点记录 `UdpInErrors`、`UdpRcvbufErrors`、`UdpSndbufErrors`、`TcpRetransSegs`；
   - SUT 与 Backend 的 `error_log`（任何非预期 error 必须人工核查）。

### 7.2 轮次作废与重跑规则（Hard Gates）

出现以下任一情况，**该轮结果标记为 `INVALID` 移入 `rejected/`，不得混入正式排名**：

- 任意失败请求、超时请求或非预期状态码（`failed > 0` 或 `non_2xx > 0`）；
- 响应体长度或抽样 SHA-256 校验失败；
- 实际协商协议版本或 TLS 1.3 Cipher Suite 与预期不符；
- 实测持续时间偏离设定值超出 `[-0.1s, +0.5s]`（捕获时钟回拨或进程卡死）；
- **HTTP/3 正式主表出现任意内核 UDP 丢包**（`ΔUdpRcvbufErrors > 0` 或 `ΔUdpSndbufErrors > 0` 或客户端 `dropped_datagrams > 0`）→ 必须降低并发档位重新做容量发现；
- **Backend CPU 超过 50%** 或 **Loadgen CPU 超过 85%**（说明瓶颈不在 SUT）；
- 单机模式出现明显系统背景抖动（预检空闲率不达标）或 `oom_kill` 事件。

### 7.3 统计汇总口径

- **主指标**：各配对轮次先分别计算单轮比值 `r_i = metric_lite_i / metric_openresty_i`，汇总报告同时给出：
  - 各自 **中位数（Median）**、离散度（`IQR / Median` 或 `CV`）；
  - **配对比值中位数** 及区间 `[min, max]`（避免跨轮次环境漂移）；
- **CPU 效率归一化**：除总 RPS 外，必报 **`CPU µs/req = Δcpu_usage_usec / completed_requests`** 与 **`Goodput per Core (MiB/s/core)`**，用于消除多 worker 命中不均或 accept loop 线程差异；
- **HTTP/3 双口径展示**：同时展示“总 RPS”与“实测活跃 worker 归一化 RPS（`RPS / active_workers`）”，若某轮未能全量命中全部 worker，必须在表注中显式标出。

---

## 8. 建议的脚本组织与配置模板

### 8.1 建议脚本目录结构

后续落地实现时，建议新建独立目录 `scripts/benchmark/openresty/`，与历史 `scripts/benchmark/all/` 解耦：

```text
scripts/benchmark/openresty/
├── README.md                  # 快速复现手册与环境要求
├── build_openresty.sh         # 下载、校验并构建 OpenResty 1.31.9.1 (OpenSSL 3.5+ / BoringSSL)
├── build_tools.sh             # 构建统一版本 h2load (含 ngtcp2+nghttp3 H3 支持) 与 curl-h3
├── prepare_payloads.sh        # 预生成 1K / 64K / 1M POST body 与 SHA-256 清单
├── configs/
│   ├── lite_nginx.conf        # Tier 1–3 纯反代等价配置
│   ├── openresty.conf         # OpenResty 1.31.9.1 纯反代等价配置 (H1/H2/H3)
│   ├── openresty_reqbuf.conf  # Tier 5 A2 消融配置 (proxy_request_buffering on)
│   ├── lite_nginx_script.conf # Tier 4 脚本路径配置 + scripts/*.js
│   └── openresty_lua.conf     # Tier 4 LuaJIT 对照配置
├── preflight.sh               # Tier 0 协议/套件/哈希/端口/Backend 容量预检
├── run_pair.sh                # 单场景 AB/BA 配对执行 + cgroup/proc/nstat/clockwatch 采集
├── run_matrix.sh              # 驱动 Tier 1 (Quick/Full)、Tier 2、Tier 3、Tier 4、Tier 5
└── summarize.py               # 解析原始结果，校验门槛，生成 CSV/JSON 与 Markdown 报告
```

### 8.2 参考等价配置模板

#### `lite_nginx.conf`（纯反代主表）

```nginx
worker_processes 4;

http {
    listen 127.0.0.1:18080;
    listen 127.0.0.1:18443 ssl http3;
    access_log off;
    client_max_body_size 16m;

    connection_pool {
        keepalive_size 256;
        keepalive_timeout 60s;
        steal auto;
        max_idle_total 512;
        initial_group_capacity 16;
    }

    upstream benchmark_backend {
        server 127.0.0.1:19001;
        connect_timeout 3s;
        read_timeout 30s;
        send_timeout 30s;
    }

    server {
        server_name localhost 127.0.0.1;
        certificate ../../../../build/http3-demo/cert.pem;
        certificate_key ../../../../build/http3-demo/key.pem;
        proxy_connect_timeout 3s;
        proxy_read_timeout 30s;
        proxy_send_timeout 30s;
        proxy_set_header Host benchmark-backend;

        location /* {
            access_log off;
            proxy_pass upstream://benchmark_backend;
            proxy_buffering off;
        }
    }
}
```

#### `openresty.conf`（OpenResty 1.31.9.1 纯反代主表）

```nginx
worker_processes 4;
error_log temp/openresty-benchmark-runtime/error.log error;
pid temp/openresty-benchmark-runtime/openresty.pid;

events {
    worker_connections 8192;
    multi_accept off;
}

http {
    access_log off;
    gzip off;
    default_type application/octet-stream;
    client_max_body_size 16m;
    keepalive_timeout 70s;
    keepalive_requests 1000000;

    client_body_temp_path temp/openresty-benchmark-runtime/client-body;
    proxy_temp_path temp/openresty-benchmark-runtime/proxy;

    upstream benchmark_backend {
        server 127.0.0.1:19001;
        keepalive 256;
        keepalive_requests 1000000;
        keepalive_timeout 60s;
    }

    server {
        listen 127.0.0.1:18080;
        listen 127.0.0.1:18443 ssl;
        listen 127.0.0.1:18443 quic reuseport;
        http2 on;
        http2_max_concurrent_streams 128;
        http3 on;
        http3_max_concurrent_streams 128;
        http3_stream_buffer_size 64k;
        quic_retry off;
        quic_gso on;
        server_name localhost 127.0.0.1;

        ssl_certificate ../../../../build/http3-demo/cert.pem;
        ssl_certificate_key ../../../../build/http3-demo/key.pem;
        ssl_protocols TLSv1.3;
        ssl_early_data off;
        ssl_session_cache off;
        ssl_session_tickets off;

        location / {
            proxy_pass http://benchmark_backend;
            proxy_http_version 1.1;
            proxy_set_header Host benchmark-backend;
            proxy_set_header Connection "";
            proxy_buffering off;
            proxy_request_buffering off;
            proxy_connect_timeout 3s;
            proxy_read_timeout 30s;
            proxy_send_timeout 30s;
        }
    }
}
```

> 启动 OpenResty 时统一附加 `-g "daemon off;"`，确保 master 与所有 worker 进程留在同一个 transient `systemd-run` cgroup 中。

---

## 9. 报告输出模板（预期交付物结构）

每次正式压测完成后，由 `summarize.py` 生成结构化数据并归档报告至 `feature/openresty_benchmark_report_<YYYYMMDD>.md`，至少包含以下 5 张核心视图：

1. **全协议 × 全报文大小 RPS / Goodput 主对比表**（分别列出 H1c、H1s、H2、H3 四个子表，列字段：`场景 | 报文大小 | lite RPS | OR RPS | 比值(lite/OR) | lite Goodput | OR Goodput | lite CPU µs/req | OR CPU µs/req | lite p99 | OR p99`）；
2. **协议栈逐层差分归因表**（以 `1 KiB`、`16 KiB`、`64 KiB`、`1 MiB` 为例，计算 `H1s/H1c`、`H2/H1s`、`H3/H2` 的相对吞吐与 CPU 增量，直观暴露 TLS/H2/H3 各自边际成本）；
3. **固定速率尾延迟曲线表（Tier 2）**（`30% / 50% / 70% / 85% R_common` 下的 `p50 / p95 / p99 / p999` 与 CPU 占用对比）；
4. **握手（Tier 3）与可编程脚本路径（Tier 4）独立对比表**；
5. **单变量消融表（Tier 5）与环境/作废样本审计附录**（列出 A1–A6 消融净效应、所有环境参数、`rejected/` 剔除记录与结论边界声明）。

---

## 10. 落地执行 Checklist

- [ ] **Phase 1：扩展 Backend 与客户端准备**
  - 扩展 [`example/http_benchmark_backend.cpp`](../example/http_benchmark_backend.cpp) 支持 `0B / 64B / 1K / 4K / 16K / 64K / 256K / 1M / 4M` 静态零分配响应端点；
  - 编写 `scripts/benchmark/openresty/build_tools.sh`，准备支持 `--h1`、H2 与 H3（`ngtcp2 + nghttp3`）的固定版本 `h2load`；
  - 核查 `http3_benchmark_client` 多源端口并发能力（确保独立 UDP 源端口 `>= 4 × server_workers`）。
- [ ] **Phase 2：构建被测与对照二进制**
  - 在独立目录 `build-bench-openresty` 构建 `lite_nginx`（Release + LTO + 独立 `FIBER_DEPS_DIR`），验证 `libcrypto.a` 为 `-O3 -DNDEBUG`；
  - 编写 `build_openresty.sh`，构建 **OpenResty 1.31.9.1**（`OR-OpenSSL 3.5+` 主基线，及可选 `OR-BoringSSL` 消融基线），保存 `nginx -V` 与 SHA-256。
- [ ] **Phase 3：编写编排与采集脚本 + Tier 0 预检**
  - 落地 `configs/`、`preflight.sh`、`run_pair.sh`、`run_matrix.sh`、`summarize.py`；
  - 通过全部 Tier 0 预检（H1c/H1s/H2/H3 正确性、SHA-256、TLS 1.3 套件一致、Backend 直压容量 >= 2×）。
- [ ] **Phase 4：执行压测矩阵**
  - 先跑 Quick 核心集（32 格）验证收敛度（CV <= 5%）与零 UDP 丢包；
  - 执行 Full 矩阵（Tier 1 56 格）→ Tier 2 延迟曲线 → Tier 3 握手 → Tier 4 脚本对比 → Tier 5 消融；
  - 如需正式发布，执行 Tier 6 长稳 soak。
- [ ] **Phase 5：汇总与出报告**
  - 运行 `summarize.py` 生成最终表格与审计记录，写入独立报告文档并归档原始数据于 `temp/openresty-benchmark-results/`。
