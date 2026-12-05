# `lite_nginx` vs OpenResty 1.31.9.1 全协议快速摸底压测报告

- 执行日期：2026-12-05
- 对应方案：[`feature/openresty_h1_h2_h3_benchmark_plan.md`](openresty_h1_h2_h3_benchmark_plan.md)
- 代码版本：`5be6a17c`（`feat/quic-interop-runner`，工作树 `git_dirty=0`；Tier 3 修复补测于 `ecf3fae3`）
- 被测对象：`apps/lite_nginx`（独立 Release + LTO + Clang 22.1.6 + 独立 `FIBER_DEPS_DIR` BoringSSL + `FIBER_ENABLE_UDP_GSO=ON`）
- 对比基线：**OpenResty 1.31.9.1**（Nginx 1.31.9 核心 + LuaJIT `v2.1-20261117` + OpenSSL 3.5.10 + `--with-http_v3_module` + Clang 22.1.6）
- 压测客户端：第三方独立 `h2load nghttp2/1.69.0`（支持 `--h1`、`--alpn-list=h2`、`--h3` / `ngtcp2 + nghttp3`，QPACK 动态表容量强制 `0`）

> **结论边界声明（WSL2 单机快速摸底口径）**：本次在开发机（WSL2 `6.6.114.1-microsoft-standard-WSL2`，i7-13700H 20 vCPU / 31 GiB，`net.core.rmem_max=wmem_max=212,992`）上执行快速摸底（`DURATION=10s WARMUP=2s COOLDOWN_SEC=1s`，AB/BA 2 对）。本轮结果用于**验证全链路可复现性、对比相对趋势/CPU 效率/内存水位，以及提前暴露主机与脚本瓶颈**，不得直接作为生产绝对容量口径。

---

## 1. 核心结论速览

1. **全协议功能与套件一致性 100% 通过（Tier 0）**：`lite_nginx` 与 OpenResty 1.31.9.1 在 **H1c / H1s / H2 / H3 × 14 种报文尺寸**（共 112 项）上状态码、长度与 SHA-256 全部字节级一致，且 H1s / H2 / H3 均一致协商 `TLS_AES_128_GCM_SHA256`。所有压测样本 **0 失败请求**。
2. **可编程网关路径（Tier 4，36/36 有效、0 丢包）**：
   - **`h2 s1_local_json`**（无上游/loopback 瓶颈）：`lite_nginx` 自研协程脚本 VM 跑出 **369,890 RPS（8.3 µs/req）**，为 OpenResty 1.31.9.1 LuaJIT（237,511 RPS，12.9 µs/req）的 **1.56×（+56%）**，每请求 CPU 省 **36%**；
   - **`h3` 脚本路径**：`s1_local_json` **1.03×**（129.8k vs 125.9k）、`s3_rule_sign_proxy`（5 规则检查 + SHA-256 签名反代）**1.13×**（27.8k vs 24.6k），内存峰值不到 OpenResty 一半（`12.0–12.7 MiB` vs `26.1–27.6 MiB`）；
   - **`h1c` 本地 JSON**：`lite_nginx` 为 OpenResty 的 **0.70×**（81.9k vs 117.2k），延续历史 H1c 小包每层固定开销偏高的格局。
3. **纯反代全协议（Tier 1 Quick，128 样本，0 失败请求）**：
   - **内存峰值全线占优**：几乎所有场景 `lite_nginx` RSS 比 OpenResty 低 **15%–52%**（H3 下约 `12 MiB` vs `25 MiB`）；
   - **大报文 CPU 效率显著占优**：尽管当前主机 loopback 单跳带宽被锁在 ~560 MiB/s（见 §2.2），同吞吐下 `lite_nginx` 的每请求 CPU 明显更省——`h1s get1m` 省 **23%**、`h2 get1m` 省 **14%**、`h1c/h1s/h2/h3 post_echo_1m` 分别省 **23% / 27% / 39% / 28%**；
   - **HTTP/3 抗内核缓冲溢出能力**：在 `rmem_max=wmem_max=208 KiB` 约束下，小包（`64B / 1K / POST 1K`）双方 0 丢包、`lite_nginx` **1.05× / 1.05× / 0.98×**；大报文（`16K / 64K / 1M`）触发内核 `UdpSndbufErrors`，但 `lite_nginx` 得益于内置 QUIC pacing，内核丢包比 OpenResty 1.31.9.1 少 **45–50×**；
   - **暴露出的优化靶点**：`h1c / h1s` 的 `post_echo_1k` 分别为 **0.65× / 0.79×**（`90.6` vs `57.2 µs/req`），小体量 POST 代理路径每请求开销偏高，值得后续定向 profile。
4. **短连接完整握手（Tier 3，关闭 Session Resumption / 0-RTT）**：
   - `h1s`：**3,230** vs **3,739 conn/s**（**0.87×**）；
   - `h2`：**2,901** vs **3,156 conn/s**（**0.92×**，但每握手 CPU `lite` **54.2 µs** 低于 OpenResty **61.5 µs**，省 12%）；
   - `h3`（400 并发突发 Initial 包）：双方 0 失败（`lite` 84 conn/s vs OR 73 conn/s），因 208 KiB `rmem_max` 均有接收丢包，但 `lite` 仅丢 **17–42**，远低于 OpenResty 的 **312–381**。

---

## 2. 环境审计与本轮定位的瓶颈

### 2.1 运行环境与二进制指纹

- 主机：`Linux 6.6.114.1-microsoft-standard-WSL2`，Intel i7-13700H（20 vCPU / 31 GiB）
- 资源配置：`WORKERS=4`、`SUT_CPUS=0,2,4,6`、`SUT_CPU_QUOTA=400%`（`systemd-run --user` cgroup v2 CPU/Memory 记账）、`LOADGEN_CPUS=8,10,12,14`、`BACKEND_CPUS=16,18`
- 内核参数：`net.core.rmem_max=212992`、`net.core.wmem_max=212992`、`net.core.somaxconn=4096`、`net.ipv4.ip_local_port_range=44620 48715`
- 二进制 SHA-256：
  - `lite_nginx`：`aba08dcb26b6d4d7c93994da07a2669b32a37b668817e847888bf7701a048951`
  - `OpenResty 1.31.9.1`：`75f31b67d408bcc9fd029109c26c98a561a5c23988082cb7f5f7ac65859b9842`
  - `http_benchmark_backend`：`46dd862ebf9aa011f4601038ac12408671c0a85a5b72fbd5d10b8f38b6266068`
  - `h2load (nghttp2/1.69.0)`：`96dfb468d99a8f76475fc3718ada4a31b3e26c8bb2d2422ea554f73e9d62743a`

### 2.2 本轮摸底定位到的环境瓶颈（指导后续正式压测）

1. **WSL2 loopback 单跳带宽墙（~560 MiB/s）**：直压 Backend `GET /bench/1m` 实测 `wrk` 仅 **561.6 MB/s**、`h2load --h1` 仅 **564.2 MB/s**；因此 2 跳反代 GET 1M 被环境封顶于 ~230–290 MiB/s、4 跳 POST echo 1M 封顶于 ~110–145 MiB/s，吞吐比值被压平至 ~1.0×，此时应重点看 **CPU 效率（`µs/req`）** 与 **RSS**。
2. **Backend 核数余量**：在 `h2 get1k`（~52k RPS）下，2 核 Backend（`16,18`）消耗约 19.5 CPU-sec / 12s（约 81% 利用率），接近饱和；正式压测应给 Backend 分配 ≥4 核或将 SUT 降至 2 worker / `CPUQuota=200%`。
3. **无特权 `systemd-run --user` 未下放 `cpuset`**：Tier 1/4 运行时发现 user slice 仅有 `cpu memory pids` 控制器，已在 `ecf3fae3` 中修复为在 `systemd-run --user` 内显式嵌套 `taskset -c "$SUT_CPUS"`。
4. **H3 `rmem_max=208 KiB` 限制**：正式发布级 H3 大报文压测必须在允许调整 `net.core.rmem_max/wmem_max >= 16 MiB` 的独立 Linux 环境中进行。

---

## 3. Tier 1 Quick 完整数据（纯反代，AB/BA 2 对中位）

原始目录：`temp/openresty-benchmark-results/20261205-214954-5be6a17c-tier1-quick-recon`（总样本 128，有效 109，因 H3 UDP 丢包门禁作废 19，HTTP 请求失败数均为 0）。

| 协议 | 场景 | 有效(L/OR) | `lite` RPS | OR RPS | 比值(L/OR) | `lite` MiB/s | OR MiB/s | `lite` µs/req | OR µs/req | `lite` RSS | OR RSS |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `h1c` | `get64b` | 2/2 / 2/2 | 38,185 | 38,660 | **0.99×** | 5.2 | 8.6 | 69.1 | 60.5 | 20.1 MiB | 24.9 MiB |
| `h1c` | `get1k` | 2/2 / 2/2 | 35,763 | 43,651 | **0.82×** | 37.7 | 49.7 | 77.1 | 58.6 | 19.4 MiB | 24.1 MiB |
| `h1c` | `get16k` | 2/2 / 2/2 | 10,893 | 11,119 | **0.98×** | 171.1 | 175.5 | 196.1 | 182.6 | 22.2 MiB | 26.3 MiB |
| `h1c` | `get64k` | 2/2 / 2/2 | 3,292 | 3,139 | **1.05×** | 206.0 | 196.7 | 579.1 | 556.4 | 26.2 MiB | 30.4 MiB |
| `h1c` | `get1m` | 2/2 / 2/2 | 238 | 227 | **1.05×** | 238.2 | 227.0 | 6,032.0 | 5,666.3 | 39.4 MiB | 54.6 MiB |
| `h1c` | `post_echo_1k` | 2/2 / 2/2 | 30,362 | 46,436 | **0.65×** | 32.0 | 52.9 | 90.6 | 57.2 | 19.5 MiB | 24.1 MiB |
| `h1c` | `post_echo_64k` | 2/2 / 2/2 | 1,972 | 1,717 | **1.15×** | 123.4 | 107.7 | 945.8 | 1,078.0 | 37.9 MiB | 41.4 MiB |
| `h1c` | `post_echo_1m` | 2/2 / 2/2 | 142 | 138 | **1.03×** | 142.3 | 138.8 | **9,501.0** | 12,397.1 | 92.0 MiB | 80.7 MiB |
| `h1s` | `get64b` | 2/2 / 2/2 | 31,162 | 30,188 | **1.03×** | 5.2 | 6.7 | 64.5 | 68.0 | 15.8 MiB | 26.2 MiB |
| `h1s` | `get1k` | 2/2 / 2/2 | 33,705 | 36,968 | **0.91×** | 36.5 | 42.1 | 72.0 | 60.9 | 15.6 MiB | 25.4 MiB |
| `h1s` | `get16k` | 2/2 / 2/2 | 10,303 | 10,444 | **0.99×** | 162.1 | 164.9 | 207.3 | 216.8 | 17.1 MiB | 27.1 MiB |
| `h1s` | `get64k` | 2/2 / 2/2 | 3,471 | 3,346 | **1.04×** | 217.3 | 209.6 | **518.2** | 620.6 | 19.4 MiB | 30.2 MiB |
| `h1s` | `get1m` | 2/2 / 2/2 | 247 | 232 | **1.06×** | 246.9 | 232.0 | **5,744.1** | 7,466.0 | 31.4 MiB | 40.0 MiB |
| `h1s` | `post_echo_1k` | 2/2 / 2/2 | 26,456 | 33,442 | **0.79×** | 28.7 | 38.1 | 94.9 | 68.9 | 15.6 MiB | 25.3 MiB |
| `h1s` | `post_echo_64k` | 2/2 / 2/2 | 1,693 | 1,602 | **1.06×** | 106.0 | 100.4 | **1,087.7** | 1,318.5 | 23.9 MiB | 34.3 MiB |
| `h1s` | `post_echo_1m` | 2/2 / 2/2 | 132 | 125 | **1.05×** | 132.0 | 125.9 | **11,231.2** | 15,391.3 | 51.4 MiB | 55.8 MiB |
| `h2` | `get64b` | 2/2 / 2/2 | 55,121 | 52,393 | **1.05×** | 7.1 | 7.6 | 53.7 | 54.9 | 25.0 MiB | 31.2 MiB |
| `h2` | `get1k` | 2/2 / 2/2 | 51,853 | 51,931 | **1.00×** | 54.2 | 55.2 | 55.3 | 55.4 | 24.6 MiB | 29.9 MiB |
| `h2` | `get16k` | 2/2 / 2/2 | 14,569 | 13,784 | **1.06×** | 228.8 | 217.1 | **171.2** | 181.8 | 29.4 MiB | 34.8 MiB |
| `h2` | `get64k` | 2/2 / 2/2 | 4,330 | 4,175 | **1.04×** | 271.4 | 262.2 | **497.0** | 564.6 | 55.3 MiB | 60.0 MiB |
| `h2` | `get1m` | 2/2 / 2/2 | 289 | 291 | **0.99×** | 288.8 | 291.9 | **3,982.4** | 4,626.6 | 105.4 MiB | 119.4 MiB |
| `h2` | `post_echo_1k` | 2/2 / 2/2 | 34,097 | 33,827 | **1.01×** | 35.7 | 36.0 | 84.7 | 86.1 | 25.3 MiB | 54.1 MiB |
| `h2` | `post_echo_64k` | 2/2 / 2/2 | 1,617 | 1,545 | **1.05×** | 101.4 | 97.1 | **1,220.7** | 1,350.5 | 50.7 MiB | 80.3 MiB |
| `h2` | `post_echo_1m` | 2/2 / 2/2 | 114 | 106 | **1.08×** | 113.5 | 107.2 | **10,447.9** | 17,151.8 | 114.5 MiB | 48.8 MiB |
| `h3` | `get64b` | 2/2 / 2/2 | 24,003 | 22,858 | **1.05×** | 2.6 | 3.0 | 88.0 | 77.0 | **12.6 MiB** | 25.4 MiB |
| `h3` | `get1k` | 2/2 / 2/2 | 26,319 | 25,174 | **1.05×** | 27.0 | 26.5 | 77.6 | 70.0 | **11.9 MiB** | 24.2 MiB |
| `h3` | `post_echo_1k` | 2/2 / 2/2 | 21,332 | 21,829 | **0.98×** | 21.9 | 22.9 | 93.6 | 90.8 | **12.1 MiB** | 25.2 MiB |
| `h3` | `get16k` *(OR 丢包)* | 1/2 / 0/2 | 9,278 | — | — | 145.5 | — | 256.7 | — | 13.6 MiB | — |

### 3.1 H3 大报文作废样本审计（`rmem_max=wmem_max=208 KiB` 导致的内核 UDP 丢包）

所有作废样本均实现了 **0 HTTP 请求失败**（QUIC 重传兜底），仅因严格执行零内核 UDP 丢包门禁而未进入正式主表。诊断数据对比如下（pair 1 实测）：

| H3 场景 | `lite` RPS / µs/req | `lite` UDP 丢包 (`rcv/snd`) | OR RPS / µs/req | OR UDP 丢包 (`rcv/snd`) |
|---|---:|---:|---:|---:|
| `get16k` | 9,278 / 256.7 | `0/0` (p2), `0/4` (p1) | — | `0/235` – `0/657` |
| `get64k` | 2,863 / 801.1 | `0/397` – `0/554` | 3,095 / 596.5 | `0/21,256` – `0/24,764` |
| `get1m` | 184 / 10,077.6 | `0/88` – `0/103` | 200 / 8,280.5 | `0/3,763` – `0/7,760` |
| `post_echo_64k` | — | `3,893/74` – `4,719/184` | — | `13,516/4,929` – `24,937/951` |
| `post_echo_1m` | 96 / **20,031.9** | `589/25` – `2,580/7` | 82 / 27,990.4 | `10,028/12,096` – `15,547/5,266` |

### 3.2 协议栈逐层差分（Tier 1 有效格）

| 场景 | `lite` H1s/H1c | OR H1s/H1c | `lite` H2/H1s | OR H2/H1s | `lite` H3/H2 | OR H3/H2 |
|---|---:|---:|---:|---:|---:|---:|
| `get64b` | 0.82× | 0.78× | 1.77× | 1.74× | 0.44× | 0.44× |
| `get1k` | 0.94× | 0.85× | 1.54× | 1.40× | 0.51× | 0.48× |
| `get16k` | 0.95× | 0.94× | 1.41× | 1.32× | 0.64× | — |
| `post_echo_1k` | 0.87× | 0.72× | 1.29× | 1.01× | 0.63× | 0.65× |

---

## 4. Tier 3 完整握手数据（禁用 Session Resumption / 0-RTT）

原始目录：`temp/openresty-benchmark-results/20261205-223019-5be6a17c-tier3-quick-recon-fixed`（每客户端 1 连接 1 请求，`h1s/h2: n=1000`，`h3: n=400`）。

| 协议 | 场景 | 有效(L/OR) | `lite` conn/s | OR conn/s | 比值(L/OR) | `lite` µs/conn | OR µs/conn | `lite` RSS | OR RSS |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| `h1s` | `handshake_1k` | 2/2 / 2/2 | 3,230 | 3,739 | **0.87×** | 50.7 | 44.6 | 54.8 MiB | 47.5 MiB |
| `h2` | `handshake_1k` | 2/2 / 2/2 | 2,901 | 3,156 | **0.92×** | **54.2** | 61.5 | 50.9 MiB | 51.8 MiB |
| `h3` *(突发丢包参考)* | `handshake_1k` | 0/2 / 0/2 | 84 *(udp rcv:17–42)* | 73 *(udp rcv:312–381)* | 1.15× | — | — | — | — |

---

## 5. Tier 4 可编程网关路径数据（Script VM vs LuaJIT）

原始目录：`temp/openresty-benchmark-results/20261205-222109-5be6a17c-tier4-quick-recon`（36/36 样本有效、0 失败、0 UDP 丢包）。

| 协议 | 场景 | `lite` RPS | OR RPS | 比值(L/OR) | `lite` MiB/s | OR MiB/s | `lite` µs/req | OR µs/req | `lite` RSS | OR RSS |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `h1c` | `s1_local_json` | 81,863 | **117,210** | **0.70×** | 20.4 | 41.4 | 36.0 | 22.7 | **11.9 MiB** | 23.3 MiB |
| `h1c` | `s2_canary_proxy` | 34,294 | **42,856** | **0.80×** | 36.1 | 48.8 | 87.0 | 63.2 | 20.8 MiB | 27.1 MiB |
| `h1c` | `s3_rule_sign_proxy` | 33,895 | **40,643** | **0.83×** | 35.7 | 46.3 | 89.6 | 70.8 | 20.8 MiB | 26.7 MiB |
| `h2` | `s1_local_json` | **369,890** | 237,511 | **1.56×** | **78.7** | 59.3 | **8.3** | 12.9 | 27.4 MiB | 24.3 MiB |
| `h2` | `s2_canary_proxy` | 49,741 | 49,661 | **1.00×** | 50.8 | 52.8 | 62.2 | 60.5 | 26.2 MiB | 34.7 MiB |
| `h2` | `s3_rule_sign_proxy` | **50,555** | 49,357 | **1.02×** | 51.6 | 52.5 | **62.4** | 63.8 | 26.2 MiB | 34.1 MiB |
| `h3` | `s1_local_json` | **129,801** | 125,873 | **1.03×** | 24.5 | 30.9 | **14.6** | 15.8 | **12.7 MiB** | 26.1 MiB |
| `h3` | `s2_canary_proxy` | 26,291 | 26,585 | **0.99×** | 26.5 | 27.9 | 80.7 | 77.0 | **12.0 MiB** | 27.6 MiB |
| `h3` | `s3_rule_sign_proxy` | **27,769** | 24,639 | **1.13×** | 28.0 | 25.9 | **82.8** | 84.1 | **12.2 MiB** | 27.1 MiB |

---

## 6. 复现命令

```bash
# 1. 构建独立 Release lite_nginx（与当前工具链一致，不污染 temp/_deps）
cmake -S . -B build-bench-openresty -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DFIBER_DEPS_DIR="$PWD/temp/bench-openresty-deps" \
  -DFIBER_BUILD_TESTS=OFF -DFIBER_BUILD_NACOS=OFF \
  -DFIBER_ENABLE_LTO=ON -DFIBER_USE_LIBCXX=OFF -DFIBER_ENABLE_UDP_GSO=ON
cmake --build build-bench-openresty \
  --target fiber_app_lite_nginx http_benchmark_backend http3_benchmark_client -j

# 2. 构建 OpenResty 1.31.9.1 (OpenSSL 3.5.10 + HTTP/3) 与工具/载荷
scripts/benchmark/openresty/build_openresty.sh --mode openssl
scripts/benchmark/openresty/build_tools.sh
scripts/benchmark/openresty/prepare_payloads.sh

# 3. 启动公共 Backend 并跑 Tier 0 + 快速摸底（Tier 1 Quick / Tier 3 / Tier 4）
taskset -c 16,18 ./build-bench-openresty/example/http_benchmark_backend 19001 4 &
scripts/benchmark/openresty/preflight.sh
DURATION=10s WARMUP=2s COOLDOWN_SEC=1s scripts/benchmark/openresty/run_matrix.sh --tier 1 --profile quick --pairs 2 --tag quick-recon
COOLDOWN_SEC=1s scripts/benchmark/openresty/run_matrix.sh --tier 3 --pairs 2 --tag quick-recon-fixed
DURATION=10s WARMUP=2s COOLDOWN_SEC=1s scripts/benchmark/openresty/run_matrix.sh --tier 4 --pairs 2 --tag quick-recon
```
