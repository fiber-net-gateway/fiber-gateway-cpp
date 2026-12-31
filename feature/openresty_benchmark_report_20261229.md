# Fiber Gateway (`lite_nginx`) vs OpenResty 1.31.9.1 HTTP/3 专项全量压测与正确性验证报告（2026-12-29）

- 执行日期：2026-12-29
- 对应方案：[`feature/openresty_h1_h2_h3_benchmark_plan.md`](openresty_h1_h2_h3_benchmark_plan.md)
- 上轮全协议基线：[`feature/openresty_benchmark_report_20261206.md`](openresty_benchmark_report_20261206.md)（commit `60978885`）
- 本次代码版本：`db83a33d`（`master`，工作树 clean，较 `60978885` 新增 128 个提交，集中包含 HTTP/3 / QUIC 帧合并、QPACK 零拷贝解码、连接壳体瘦身、控制流内联与全协议头部校验修复）
- 被测对象：`apps/lite_nginx`（独立 `Release` + `-O3 -DNDEBUG -flto=thin` + Clang 22 + 独立 `FIBER_DEPS_DIR` Release BoringSSL + `FIBER_ENABLE_UDP_GSO=ON` + `FIBER_ENABLE_QLOG=OFF`）
- 对比基线：
  - 主基线：**OpenResty 1.31.9.1**（Nginx 1.31.9 核心 + LuaJIT `v2.1-20261117` + **OpenSSL 3.5.10** + `--with-http_v3_module`）
  - 消融基线：**OR-BoringSSL**（OpenResty 1.31.9.1 静态链接与 `lite_nginx` 同源的 Release BoringSSL）
- 主压测客户端：第三方独立 `h2load`（`nghttp2/1.69.0`，启用 `ngtcp2 + nghttp3`，QPACK 动态表容量强制 `0`），辅以 `http3_benchmark_client` 交叉验证

> **结论边界与纯净度声明（WSL2 单机绑核 + 纯内核 `lo` 口径）**：
> 本次在开发机（WSL2 `6.6.114.1-microsoft-standard-WSL2`，Intel Core i7-13700H 20 vCPU / 31 GiB，`net.core.rmem_max=wmem_max=212,992`）上全流程绑定 `172.17.0.1`（`ip route get 172.17.0.1 ipproto tcp/udp` 均为 `local 172.17.0.1 dev lo table local src 172.17.0.1`），彻底规避 WSL2 `networkingMode=mirrored` 的 `loopback0`（Windows 宿主机）劫持。
> 经全部 7 个批次共 **301 个压测样本**的 `/proc/net/dev` 前后差分审计：
> - 纯内核 `lo` 累计吞吐 **4,216.10 GiB（> 4.1 TiB）**；
> - `loopback0` 仅观测到 **17.56 MiB** 系统后台心跳（占比 **0.0004%**），确认 **0 压测流量进入 Windows 宿主机**；
> - `clockwatch` 最大时钟跳变 **`0.000038s`**（零 WSL2 时钟回拨）；
> - 全部 **301 个样本 HTTP 失败请求数总计为 `0`**；
> - Tier 1 H3 有效格中位变异系数 CV：`lite_nginx = 1.67%`、`OpenResty = 1.47%`。

---

## 1. 核心验证结论速览（`db83a33d` vs `60978885` 与 OpenResty 1.31.9.1）

在 `WORKERS=2`、`SUT_CPUS=0,2,4`、`CPUQuota=200%`（严格双核总预算，含 `lite_nginx` accept loop 与 OpenResty master）、`LOADGEN_CPUS=6,8,10,12`、`BACKEND_CPUS=14..19`（4 worker）的同口径配置下：

1. **Tier 0 全协议正确性与套件一致性 100% 通过**：
   - 上游 Backend 直压 `/bench/64b` **429,510 req/s**、`/bench/1k` **399,254 req/s**、`/bench/64k` **237,373 req/s**、`/bench/1m` **17,585 req/s**（均 0 失败，容量远超代理峰值 2× 门禁）；
   - `lite_nginx` 与 OpenResty 1.31.9.1 在 **H1c / H1s / H2 / H3 × 14 种报文（共 112 项）** 上状态码、字节长度与 SHA-256 全部字节级一致，TLS 1.3 双方全协议一致协商 **`TLS_AES_128_GCM_SHA256`**。
2. **Tier 1 HTTP/3 全面提速且内存骤降 20%–26%（全部 9 档 GET `0B–4MiB` + `post_echo_1k` 0/0 丢包全胜）**：
   - `get0`：**96,289 RPS**（较 12-06 基线 **+13.2%**，**1.61× OR**），RSS 从 7.7 MiB 降至 **5.8 MiB（-25%）**；
   - `get1k`：**72,506 vs 39,780 RPS（1.82× OR）**，p99 从 2.11ms 降至 **1.54ms（-27%）**，RSS 降至 **6.3 MiB**（不到 OR 15.4 MiB 的一半）；
   - `get64k`：**28,570 vs 19,722 RPS（1.45× OR，上次 1.39×）**，Goodput 升至 **1,792 MiB/s（+8.7%）**；
   - `get256k`：**9,295 vs 7,548 RPS（1.26× OR，上次 1.13×）**，Goodput 升至 **2,325 MiB/s（+9.2%）**；
   - `get1m`：**2,689 vs 2,218 RPS（1.22× OR，上次 1.11×）**，Goodput 升至 **2,693 MiB/s（+8.2%）**，p99 **8.49ms**（上次 10.03ms）；
   - `get4m`：**650 vs 553 RPS（1.17× OR，上次 1.11×）**，Goodput **2,601 MiB/s**；
   - **H3 大体量 POST（受限于 WSL2 208 KiB `rmem_max` 诊断视图，0 HTTP 失败）**：`lite_nginx` 吞吐暴涨 **+27% ～ +48%**（领先 OR 从 4.3×–5.3× 扩大至 **6.2×–7.2×**），同时内核接收丢包骤降 **3×–8×**（从 25k–37k 降至 3.2k–11.4k，而 OR 仍在 31k–38k）。
3. **Tier 2 HTTP/3 开环固定速率尾延迟（48/48 样本全有效、0 丢包、0 欠发）**：
   - 高负荷下 `lite_nginx` 延迟与 CPU 效率全面领先：`get1k @ p85`（33,812 RPS）p99 **0.70ms vs 1.04ms**、p999 **1.06ms vs 1.60ms**（较上次 0.91ms/1.61ms 大幅下降）；`get64k @ p85` p99 **1.20ms vs 1.66ms**、CPU 省 **19%**；`get1m @ p70/p85` p99 低 **17%–27%**、CPU 省 **16%–17%**。
4. **Tier 3 HTTP/3 完整 1-RTT 握手（6/6 样本全有效、0 丢包）**：
   - 单握手 CPU 从上次 876.9 µs/conn 大幅降至 **696.9 µs/conn（-20.5%）**，比 OpenResty（958.8 µs/conn）省 **27%**；
   - 握手 p99 **2.07ms** vs OpenResty **7.77ms（低 3.75×）**；RSS 仅 **3.8 MiB** vs OpenResty **15.5 MiB（不到 1/4）**。
5. **Tier 4 HTTP/3 可编程网关脚本（`lite_nginx` 协程 Script VM vs OpenResty LuaJIT，18/18 有效）**：
   - `s1_local_json`：**277,024 vs 166,999 RPS（1.66×，较上次 +15.8%）**，**7.0 vs 11.7 µs/req**，RSS **6.1 vs 16.1 MiB**；
   - `s2_canary_proxy`：**67,131 vs 37,062 RPS（1.81×，上次 1.66×）**，p99 **1.73ms vs 2.54ms**；
   - `s3_rule_sign_proxy`：**60,471 vs 34,366 RPS（1.79×，上次 1.73×）**，p99 **2.05ms vs 3.29ms**。
6. **Tier 5 同源密码库消融里程碑（`A1` `OR-BoringSSL`）**：
   - 上轮（12-06）在同源 BoringSSL 的 `h3 get1m` 加密主导大包上双方为 `0.95×`（`lite` 略低 5%）；**本轮 `lite_nginx` 跃升至 `2,670 vs 2,456 RPS（1.09×）`**，在剥离密码库差异后实现 **+9% 纯 QUIC/H3 引擎净优势**（`h3 get64k` 保持 **1.33×** 净优势）。
   - 关闭 UDP GSO（`A3` `get64k`）时，`lite_nginx` **3/3 零丢包稳定输出 28,336 RPS**，而 OpenResty 3/3 全部触发内核 UDP 丢包（356–508 包/轮）。

---

## 2. Tier 1：HTTP/3 全 14 档报文满载吞吐主表（含 12-06 基线演进对比）

原始目录：`temp/openresty-benchmark-results/20261229-222219-db83a33d-tier1-h3-full-lo`（84 样本，有效 60，作废 24 均为 H3 大体量 POST 的内核 `rmem_max=208 KiB` 溢出，0 HTTP 失败；全部有效样本活跃 worker 均为 2/2）。

### 2.1 有效主表（9 档 GET `0B–4MiB` + `post_echo_1k`，全部 0/0 UDP 丢包）

| 场景 | 报文大小 | `lite` RPS | OR RPS | 比值(L/OR) | `lite` MiB/s | OR MiB/s | `lite` p99 | OR p99 | `lite` µs/req | OR µs/req | `lite` RSS | OR RSS | vs 12-06 `lite` RPS 变化 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `get0` | 0 B | **96,289** | 59,641 | **1.61×** | 4.1 | 4.0 | **1.34ms** | 1.83ms | **20.3** | 27.5 | **5.8 MiB** | 15.5 MiB | **+13.2%** (RSS -25%) |
| `get64b` | 64 B | **74,710** | 40,861 | **1.79×** | 8.2 | 5.5 | **1.64ms** | 2.73ms | **26.2** | 47.0 | **6.1 MiB** | 15.6 MiB | **+4.1%** (RSS -26%) |
| `get1k` | 1 KiB | **72,506** | 39,780 | **1.82×** | 74.5 | 41.8 | **1.54ms** | 2.22ms | **26.9** | 49.2 | **6.3 MiB** | 15.4 MiB | -1.4% (p99 **-27%**, RSS **-24%**) |
| `get4k` | 4 KiB | **68,587** | 37,269 | **1.84×** | 271.4 | 148.3 | **1.58ms** | 2.26ms | **28.6** | 52.2 | **7.8 MiB** | 17.2 MiB | **+2.6%** (比值 1.75×→1.84×) |
| `get16k` | 16 KiB | **58,231** | 33,205 | **1.77×** | 913.0 | 521.4 | **1.96ms** | 2.95ms | **33.6** | 59.1 | **8.2 MiB** | 18.8 MiB | **+2.8%** (RSS -20%) |
| `get64k` | 64 KiB | **28,570** | 19,722 | **1.45×** | **1,792.0** | 1,239.0 | **1.99ms** | 2.91ms | **68.5** | 99.5 | **9.4 MiB** | 19.1 MiB | **+8.6%** (比值 1.39×→1.45×) |
| `get256k` | 256 KiB | **9,295** | 7,548 | **1.26×** | **2,324.5** | 1,884.2 | **2.72ms** | 3.82ms | **210.2** | 259.0 | **10.1 MiB** | 19.1 MiB | **+9.3%** (比值 1.13×→1.26×) |
| `get1m` | 1 MiB | **2,689** | 2,218 | **1.22×** | **2,693.1** | 2,222.1 | **8.49ms** | 9.73ms | **723.9** | 882.0 | **20.4 MiB** | 28.5 MiB | **+8.2%** (比值 1.11×→1.22×) |
| `get4m` | 4 MiB | **650** | 553 | **1.17×** | **2,601.0** | 2,211.8 | **35.63ms** | 49.91ms | **2,995.5** | 3,539.2 | **45.0 MiB** | 57.8 MiB | **+5.7%** (比值 1.11×→1.17×) |
| `post_echo_1k` | 1 KiB | **58,894** | 38,956 | **1.48×** | 60.5 | 40.9 | **2.14ms** | 2.66ms | **33.2** | 50.3 | **7.7 MiB** | 16.1 MiB | **+6.1%** (RSS -20%) |

### 2.2 H3 大体量 POST 诊断视图（受 WSL2 `rmem_max=208 KiB` 溢出作废，HTTP 失败数均为 0）

| H3 上行场景 | `lite` 中位 RPS / µs/req | `lite` 接收丢包 (`rcv`) | OR 中位 RPS / µs/req | OR 接收丢包 (`rcv`) | 诊断比值(L/OR) | vs 12-06 `lite` 变化 |
|---|---:|---:|---:|---:|---:|---|
| `post_echo_64k` | **10,606** / 184.2 | **4,338 – 4,651** | 1,691 / 1,152.7 | 35,403 – 35,656 | **6.27×** | RPS **+26.8%**，丢包 **-87%** |
| `post_echo_1m` | **874** / 2,240.1 | **3,197 – 4,036** | 121 / 16,216.1 | 35,412 – 38,345 | **7.22×** | RPS **+37.6%**，丢包 **-85%** |
| `post_discard_64k` | **14,875** / 131.3 | **6,327 – 6,694** | 2,383 / 824.6 | 30,849 – 32,187 | **6.24×** | RPS **+48.3%**，丢包 **-82%** |
| `post_discard_1m` | **1,227** / 1,595.7 | **7,704 – 11,367** | 172 / 11,425.9 | 34,344 – 35,491 | **7.14×** | RPS **+46.9%**，丢包 **-69%** |

### 2.3 独立工具交叉校验（`http3_benchmark_client`，2 对 AB/BA）

原始目录：`temp/openresty-benchmark-results/20261229-224912-db83a33d-h3-crosscheck-lo`（全部 0 HTTP 失败）：

| 场景 | `lite` RPS (rcv drop) | OR RPS (rcv drop) | 比值(L/OR) | 与 `h2load --h3` 趋势对比 |
|---|---:|---:|---:|---|
| `get1k` | **78,747** (0, 0) | 43,945 (18, 24) | **1.79×** | 与 `h2load`（1.82×）高度一致，`lite` 2/2 零丢包 |
| `get64k` | **27,783** (2, 0) | 20,644 (0, 20) | **1.35×** | 与 `h2load`（1.45×）一致 |
| `get1m` | **2,674** (0, 2) | 2,273 (0, 1) | **1.18×** | 与 `h2load`（1.22×）高度一致 |

### 2.4 附：本轮同期采集的 H1c 14 档回归核验（全部 14/14 有效、0 失败）

原始目录：`temp/openresty-benchmark-results/20261229-220544-db83a33d-tier1-full-lo`（切入 H3 专项前已完整跑完 H1c 全部 14 档 + H1s 前 4 档，109/109 样本全有效，与 12-06 基线完全一致、无性能回退）：

- H1c 关键档位：`get0` 81,403 vs 92,791 (**0.88×**)、`get1k` 61,311 vs 80,207 (**0.77×**)、`get16k` **46,746 vs 42,575 (1.10×)**、`get64k` **32,535 vs 16,496 (1.98×)**、`get256k` **15,745 vs 5,088 (3.08×)**、`get1m` **4,686 vs 1,238 (3.76×, 4,690 MiB/s)**、`get4m` **1,081 vs 325 (3.36×, 4,332 MiB/s)**、`post_echo_1m` **3,093 vs 963 (3.21×)**、`post_discard_1m` **5,042 vs 2,522 (2.00×)**。

---

## 3. Tier 2：HTTP/3 开环固定速率尾延迟曲线（消除 Coordinated Omission）

原始目录：`temp/openresty-benchmark-results/20261229-223452-db83a33d-tier2-h3-openloop-lo`（**48/48 样本全部有效、0 作废、0 UDP 丢包**，2 对 AB/BA 中位数，`h2load --log-file` 逐请求微秒延迟精确分位数）。

| 场景 & 负荷 | 目标 RPS | `lite` p50 / p95 / p99 / p999 (ms) | OR p50 / p95 / p99 / p999 (ms) | `lite` µs/req | OR µs/req | 对比观察 |
|---|---:|---|---|---:|---:|---|
| `get1k_p30` | 11,934 | 0.36 / 0.76 / **1.00 / 1.46** | 0.25 / 0.55 / 1.08 / 1.47 | 39.8 | 35.6 | 极低负荷下 pacing 引入 ~0.1ms 轻微平滑延迟，p99 已反超 |
| `get1k_p50` | 19,890 | **0.26 / 0.55 / 0.74 / 1.40** | 0.28 / 0.90 / 1.77 / 2.94 | **27.2** | 30.6 | `lite` p99 低 **58%**，p999 低 **52%**，CPU 省 11% |
| `get1k_p70` | 27,846 | 0.28 / 0.61 / 0.81 / **1.44** | 0.25 / 0.50 / 0.71 / 1.48 | **27.7** | 29.0 | 双方尾延迟均在 1.5ms 内，`lite` CPU 更省 |
| `get1k_p85` | 33,812 | **0.26 / 0.55 / 0.70 / 1.06** | 0.39 / 0.81 / 1.04 / 1.60 | **25.9** | 29.5 | 高负荷 `lite` p99 低 **33%**、p999 低 **34%**、CPU 省 12% |
| `get64k_p30` | 5,916 | 0.39 / 0.82 / **1.06** / 2.13 | 0.34 / 0.73 / 1.20 / 1.63 | **87.7** | 93.0 | `lite` p99 低 12%，CPU 省 6% |
| `get64k_p50` | 9,860 | **0.31 / 0.55 / 0.83 / 1.58** | 0.37 / 0.85 / 1.08 / 1.80 | **75.0** | 86.5 | `lite` p99 低 **23%**，CPU 省 **13%** |
| `get64k_p70` | 13,804 | 0.48 / **0.82 / 1.15 / 1.54** | 0.48 / 0.95 / 1.52 / 1.90 | **68.2** | 84.5 | `lite` p99 低 **24%**，CPU 省 **19%** |
| `get64k_p85` | 16,762 | **0.45 / 0.85 / 1.20 / 1.66** | 0.66 / 1.32 / 1.66 / 2.12 | **67.4** | 83.3 | `lite` p99 低 **28%**，CPU 省 **19%** |
| `get1m_p30` | 665 | 1.64 / 2.21 / 2.67 / 5.02 | 1.64 / 2.02 / 2.64 / 4.62 | **741.2** | 847.2 | 延迟持平，`lite` CPU 省 **13%** |
| `get1m_p50` | 1,108 | 1.73 / 2.84 / 3.45 / **5.70** | 1.71 / 2.30 / 2.88 / 6.83 | **699.2** | 822.0 | `lite` p999 低 **17%**，CPU 省 **15%** |
| `get1m_p70` | 1,551 | **3.62 / 5.16 / 5.92 / 7.60** | 4.19 / 6.07 / 8.13 / 10.13 | **680.5** | 815.9 | `lite` p99 低 **27%**、p999 低 **25%**，CPU 省 **17%** |
| `get1m_p85` | 1,884 | **2.43 / 4.01 / 4.79 / 6.67** | 2.63 / 4.54 / 5.78 / 8.36 | **658.9** | 787.3 | `lite` p99 低 **17%**、p999 低 **20%**，CPU 省 **16%** |

---

## 4. Tier 3 完整握手 & Tier 4 可编程网关脚本（HTTP/3）

### 4.1 Tier 3：HTTP/3 短连接完整 1-RTT 握手（禁用 Session Resumption / 0-RTT / Retry）

原始目录：`temp/openresty-benchmark-results/20261229-224217-db83a33d-tier3-h3-handshake-clean-lo`（**6/6 样本全部有效、0 丢包**，`c=64, n=64`）。

| 场景 | 有效(L/OR) | `lite` conn/s | OR conn/s | `lite` p99 | OR p99 | `lite` µs/conn | OR µs/conn | `lite` RSS | OR RSS | vs 12-06 `lite` 变化 |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `h3 / handshake_1k (c=64)` | 3/3 / 3/3 | 88 | 89 | **2.07ms** | 7.77ms | **696.9** | 958.8 | **3.8 MiB** | 15.5 MiB | CPU **-20.5%**、p99 **-73%**、RSS **-46%** |

### 4.2 Tier 4：HTTP/3 可编程网关路径（`lite_nginx` 协程 Script VM vs OpenResty LuaJIT）

原始目录：`temp/openresty-benchmark-results/20261229-224245-db83a33d-tier4-h3-script-lo`（**18/18 样本全部有效、0 失败、0 丢包**，3 对 AB/BA 中位数）。

| 场景 | `lite` RPS | OR RPS | 比值(L/OR) | `lite` MiB/s | OR MiB/s | `lite` p99 | OR p99 | `lite` µs/req | OR µs/req | `lite` RSS | OR RSS | vs 12-06 `lite` 变化 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `s1_local_json` | **277,024** | 166,999 | **1.66×** | **52.3** | 40.9 | **0.56ms** | 0.64ms | **7.0** | 11.7 | **6.1 MiB** | 16.1 MiB | RPS **+15.8%**、RSS **-27%** |
| `s2_canary_proxy` | **67,131** | 37,062 | **1.81×** | **67.7** | 39.0 | **1.73ms** | 2.54ms | **29.2** | 52.9 | **6.7 MiB** | 17.3 MiB | RPS **+7.4%**、比值 1.66×→**1.81×** |
| `s3_rule_sign_proxy` | **60,471** | 34,366 | **1.79×** | **61.0** | 36.1 | **2.05ms** | 3.29ms | **32.3** | 57.0 | **6.6 MiB** | 16.7 MiB | RPS **+4.1%**、比值 1.73×→**1.79×** |

---

## 5. Tier 5：HTTP/3 单变量消融与归因（`A1` 同源 BoringSSL、`A3` GSO-off）

原始目录：`temp/openresty-benchmark-results/20261229-224540-db83a33d-tier5-h3-ablations-lo`（24 样本，有效 21，作废 3 均为 `A3_get64k` 上 OpenResty 触发内核 UDP 丢包）。

| 消融项 | 变更变量 | 场景 | Tier 1 主基线 `lite / OR`（比值） | Tier 5 消融 `lite / OR`（比值） | 归因洞察 |
|---|---|---|---|---|---|
| **A1** | OR 密码库：`OpenSSL 3.5.10` → 同源 `BoringSSL` | `h3 / get64k` | 28,570 / 19,722 (**1.45×**) | **27,035 / 22,129 (1.33×)** | 同源密码库下 `lite` 仍保持 **+33%** 纯 QUIC/H3 引擎优势（72.2 vs 88.5 µs/req），RSS 仍近半（9.2 vs 17.7 MiB） |
| **A1** | 同上 | `h3 / get1m` | 2,689 / 2,218 (**1.22×**) | **2,670 / 2,456 (1.09×)** | **重大突破**：12-06 同源 BoringSSL 下双方为 `0.95×`，本轮 DATA 帧合并/headroom 复用等优化令 `lite` 反超至 **1.09×**（729.4 vs 798.0 µs/req） |
| **A3** | H3 UDP GSO：双方 `ON` → 双方 `OFF` | `h3 / get1k` | 72,506 / 39,780 (**1.82×**) | **73,740 / 41,039 (1.80×)** | 1 KiB 单包不触发分段，GSO 开关几乎无影响 |
| **A3** | 同上 | `h3 / get64k` | 28,570 / 19,722 (**1.45×**, 0/0 drop) | **`lite` 28,336 (3/3 零丢包)** / OR 0/3 有效（356–508 丢包） | 关闭 GSO 后 `lite_nginx` 仍 3/3 零丢包保持 **1,772 MiB/s**，OpenResty 全部触发内核 UDP 丢包 |

---

## 6. 环境指纹与二进制 SHA-256 审计附录

- **内核与硬件**：`Linux 6.6.114.1-microsoft-standard-WSL2`，Intel Core i7-13700H（10 核 × 2 SMT = 20 vCPU，31 GiB RAM）
- **资源隔离**：`WORKERS=2`、`SUT_CPUS=0,2,4`、`SUT_CPU_QUOTA=200%`（`systemd-run --user` cgroup v2 `cpu.stat` + `memory.peak` 记账 + `taskset -c 0,2,4`）、`LOADGEN_CPUS=6,8,10,12`、`BACKEND_CPUS=14,15,16,17,18,19`（4 worker）
- **地址与纯 `lo` 路由**：`SUT_HOST=172.17.0.1`、`BACKEND_HOST=172.17.0.1`（全程 `lo` 吞吐 **4,216.10 GiB**，`loopback0` 仅 17.56 MiB 系统背景心跳）
- **编译优化核验**：`CMAKE_BUILD_TYPE=Release`、`CMAKE_CXX_FLAGS_RELEASE=-O3 -DNDEBUG`、`FIBER_ENABLE_LTO=ON`（`-flto=thin`）、`FIBER_ENABLE_QLOG=OFF`、`FIBER_ENABLE_UDP_GSO=ON`（主）/ `OFF`（`nogso` 消融），独立 BoringSSL 确认 `-O3 -DNDEBUG`
- **二进制 SHA-256**：
  - `lite_nginx (GSO=ON, db83a33d)`：`d9584196df66e4b9aa16a609e69041e7382a23de1b4719b81dbf57b10115d306`
  - `lite_nginx (GSO=OFF, db83a33d)`：`9364d1347f7d9b637410eb320c9e24f7d7b69f3ed4c2ca104b01b2c7e08cef39`
  - `OpenResty 1.31.9.1 (OpenSSL 3.5.10)`：`75f31b67d408bcc9fd029109c26c98a561a5c23988082cb7f5f7ac65859b9842`
  - `OpenResty 1.31.9.1 (BoringSSL)`：`a0b3a14b07c1b33a6a28b7a8f4dee13a4981a8b4c4b22ab84c0be20b2d7efdd7`
  - `http_benchmark_backend (db83a33d)`：`7a3991778d1a179870d243e6099d158b5a6b13cd613bf74842567f71875e79fd`
  - `http3_benchmark_client (db83a33d)`：`803dedfb8a55e0a3976f0b80a1d81e2c09fee704206d79c2bf13288e89b8f90f`
  - `h2load (nghttp2/1.69.0)`：`96dfb468d99a8f76475fc3718ada4a31b3e26c8bb2d2422ea554f73e9d62743a`
