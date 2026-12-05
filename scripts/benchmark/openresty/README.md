# `lite_nginx` vs OpenResty 1.31.9.1 全协议压测套件

对应完整设计文档：[`feature/openresty_h1_h2_h3_benchmark_plan.md`](../../../feature/openresty_h1_h2_h3_benchmark_plan.md)。

## 快速开始

### 1. 构建 `lite_nginx`、`http_benchmark_backend` 与 `http3_benchmark_client`（独立 Release + 独立依赖目录）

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

### 2. 构建最新版本 OpenResty 1.31.9.1（支持 H1 / H2 / H3）

```bash
# 主对照基线：OpenResty 1.31.9.1 + OpenSSL 3.5.x（生产形态）
scripts/benchmark/openresty/build_openresty.sh --mode openssl

# 可选消融基线：OpenResty 1.31.9.1 + 同源 BoringSSL（剥离密码库差异）
scripts/benchmark/openresty/build_openresty.sh --mode boringssl
```

### 3. 准备压测客户端与载荷

```bash
scripts/benchmark/openresty/build_tools.sh
scripts/benchmark/openresty/prepare_payloads.sh
```

### 4. 启动公共 Backend 并运行 Tier 0 预检

```bash
# 建议单机绑定空闲偶数核（示例：16,18）
taskset -c 16,18 ./build-bench-openresty/example/http_benchmark_backend 19001 4 &

# 预检：校验 H1c/H1s/H2/H3 全部报文尺寸的状态码、长度、SHA-256、TLS 1.3 套件及 Backend 容量
scripts/benchmark/openresty/preflight.sh
```

### 5. 运行压测矩阵并生成报告

```bash
# Quick 核心集（4 协议 × 8 核心场景 = 32 格，默认 5 对 AB/BA）
scripts/benchmark/openresty/run_matrix.sh --tier 1 --profile quick --pairs 5

# Full 全尺寸矩阵（4 协议 × 14 场景 = 56 格）
scripts/benchmark/openresty/run_matrix.sh --tier 1 --profile full --pairs 5

# Tier 2：固定速率尾延迟曲线（30%/50%/70%/85% R_common，需先产出 Tier 1 结果目录）
scripts/benchmark/openresty/run_matrix.sh --tier 2 --tier1-dir temp/openresty-benchmark-results/<run-dir>

# Tier 3：短连接完整握手（H1s/H2/H3）
scripts/benchmark/openresty/run_matrix.sh --tier 3 --pairs 5

# Tier 4：可编程网关路径（lite_nginx Script VM vs OpenResty LuaJIT）
scripts/benchmark/openresty/run_matrix.sh --tier 4 --pairs 5

# Tier 5：单变量消融（A2 reqbuf / A3 GSO / A1 BoringSSL 等）
scripts/benchmark/openresty/run_matrix.sh --tier 5 --pairs 3

# 汇总结果生成 CSV / JSON / Markdown 报告
python3 scripts/benchmark/openresty/summarize.py temp/openresty-benchmark-results/<run-dir>
```

## 常用环境变量覆盖

| 变量 | 默认值 | 说明 |
|---|---|---|
| `LITE_BIN` | `build-bench-openresty/apps/lite_nginx` | 被测 `lite_nginx` 二进制 |
| `OPENRESTY_BIN` | `temp/openresty-1.31.9.1-openssl/nginx/sbin/nginx` | 对照 OpenResty 二进制 |
| `BACKEND_BIN` | `build-bench-openresty/example/http_benchmark_backend` | 公共上游二进制 |
| `H2LOAD_BIN` | `temp/openresty-benchmark-tools/bin/h2load` | 主压测客户端（支持 H1/H2/H3） |
| `H3_CLIENT_BIN` | `build-bench-openresty/example/http3_benchmark_client` | 仓库 H3 诊断交叉客户端 |
| `SUT_CPUS` | `0,2,4,6` | SUT 绑核列表 |
| `SUT_CPU_QUOTA` | `400%` | `systemd-run` cgroup CPU 配额 |
| `LOADGEN_CPUS` | `8,10,12,14` | 压测客户端绑核列表 |
| `BACKEND_CPUS` | `16,18` | 上游绑核列表 |
| `WORKERS` | `4` | 双方 `worker_processes` 数量 |
| `DURATION` | `20s` | 单轮测量时长 |
| `WARMUP` | `5s` | 单轮预热时长 |
| `USE_SYSTEMD_RUN` | `auto` | `auto`（可用时优先用 `systemd-run --user` 记账）/ `off`（退回 `taskset`） |
