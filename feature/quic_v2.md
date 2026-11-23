# QUIC v2(RFC 9369)与版本协商设计

日期:2026-11-23。基线:master(362b7c20)。

## 1. 目标与范围

- 实现 QUIC v2(RFC 9369,版本号 `0x6b3343cf`)。v2 有意设计为 v1 的"常量替换"变体:
  **0 个协议逻辑差异,全部差异都是可参数化的常量**。实现主轴是把散落各处的隐式 v1
  常量收编成显式的版本参数表,然后加一行 v2。
- 补完版本协商闭环(RFC 9000 §6):本仓服务端 VN 发送与客户端 VN 校验已存在,
  缺口是客户端收到 VN 后的**版本回落重启**。
- 不做:单连接多版本并存、连接中途换版本、服务端主动升级(QUIC 协商永远取客户端
  offered version)。

## 2. 已拍板决策(2026-11-23)

| # | 决策 |
|---|------|
| D1 | 客户端默认尝试顺序 `[v2, v1]`:先发 v2 Initial,VN 后回落 v1 |
| D2 | 服务端 v2 默认开启:默认支持版本 `[v2, v1]`(双版本同时接纳) |
| D3 | 客户端反欺骗延迟严格按 RFC 9000 §6.2.1(收到 VN 后 ≥3×PTO 才能用新版本发包) |
| D4 | 实现 grease(RFC 8999):服务端 VN 列表掺入 `0x?a?a?a?a` grease 版本;客户端可选 grease 探测(S4) |

## 3. RFC 差异清单(全部为常量)

| 项 | v1 (RFC 9001) | v2 (RFC 9369) |
|---|---|---|
| 版本号 | `0x00000001` | `0x6b3343cf`(§3.1) |
| Initial salt(20B) | `38762cf7f55934b34d179ae6a4c80cadccbb7f0a` | `0dede3def700a6db819381be6e269dcbf9bd2ed9`(§3.3.1) |
| 包保护 HKDF 标签 | `quic key` / `quic iv` / `quic hp` | `quicv2 key` / `quicv2 iv` / `quicv2 hp`(§3.3.2) |
| 密钥更新标签 | `quic ku` | `quicv2 ku` |
| Retry 完整性静态 key/nonce | `be0c690b9f66575a1d766b54e368c84e` / `461599d35d632bf2239825bb` | `8fb4b01b56ac48e260fbcbcead7ccc92` / `d86969bc2d7c6d9990efb04a`(§3.3.3) |
| **长头 Type 位(0x30 掩码)** | Initial=00 / 0-RTT=01 / Handshake=10 / Retry=11 | **Initial=01 / 0-RTT=10 / Handshake=11 / Retry=00**(§3.2) |

> 2026-11-23 RFC 原文核对修正两处:①v2 **没有**传输参数 TLS 扩展号变更(0x39 两版本
> 通用,S1 预留的 `quic_transport_params_type` 线程化已在 S2 回退);②长头 Type 位
> 全排列不同 —— 原方案误把"长头布局"整体列为不变项,布局不变但类型编码必须参数化
> (QuicVersionSpec 的 `*_type_bits` 四字段)。

**v2 常量全部可从 RFC 给出的生成公式独立派生**(version=sha256("QUICv2 version
number")[:4]、salt=sha256("QUICv2 salt")[:20]、retry 静态值=sha256("QUICv2 retry
secret") 经 quicv2 标签展开),`feature/quic_v2_kat.py` 一键复核并与 RFC 9369
Appendix A 向量交叉验证 —— 常量零手抄风险。

### 3.1 RFC 9368 带来的必做项(S2/S3 范围修正)

RFC 9369 §4:"任何支持 v2 的端点 **MUST** 发送、处理并校验 RFC 9368 的
`version_information` 传输参数"(TP id 0x11:Chosen Version + Available Versions):

- 结构性解析失败(长度非 4 倍、Chosen/Available 为 0、客户端 Available 不含
  Chosen)→ TRANSPORT_PARAMETER_ERROR 关闭(RFC 9368 §4)。
- 语义失配(peer Chosen ≠ 连接版本)→ **VERSION_NEGOTIATION_ERROR(0x11,新增传输
  错误码)**关闭。
- v1 连接不发送该参数(v1-only 对端依赖 RFC 9368 §8 的容忍规则)。
- S3 追加:client" reacted-to-VN"状态跟踪 + Available Versions"会同选择"校验 +
  §8 v1 缺省回退。

兼容协商(compatible negotiation,RFC 9368 §2.3:v1↔v2 握手中途无 RTT 损失切换)
是 SHOULD:**暂不实现**。理由:D1(客户端 v2 优先)+ 不兼容 VN 回落已功能完备,
兼容协商需要首飞转换与双版本 Initial 密钥并存,收益(省一 RTT)与本实现当前阶段
不匹配;列为后续独立事项。

语义要点:

- 标签替换作用于**所有 packet number space** 的包保护派生(Initial/Handshake/1-RTT 的
  traffic secret → key/iv/hp 映射),以及 key update(ku 标签)。不只是 Initial。
- `client in` / `server in` 标签不变,Initial 秘密仅靠换盐区分(S2 时以 RFC 原文核对;
  若有出入,KAT 会红)。
- 不变项:帧格式、长/短头布局、PN 混淆与 16B 采样、Retry 包格式、CID 语义、
  拥塞/恢复、状态机、1200B 最小 datagram。
- ALPN 仍为 `h3`,HTTP/3 层零感知。

## 4. 现状盘点(2026-11-23,census)

已就绪:

- VN 包构造 `quic_create_version_negotiation_packet`(src/quic/QuicPacketCodec.cpp:94),
  但支持版本列表写死 v1(:125)。
- 服务端 VN 发送:UnsupportedVersion → 1200B 下限 → stateless 限速
  (src/quic/QuicUdpEndpoint.cpp:1352)→ 构造发送(QuicUdpEndpoint.cpp:1780 起)。
- 客户端 VN 校验(角色/状态门、DCID=local CID、SCID=original DCID、列表非空、
  "列表含 offered version 则丢弃")全部已实现:src/quic/QuicConnection.cpp:2454。
  但校验通过后仅 `fail_client_connect(NotSupported)`(QuicConnection.cpp:2485)。
- `QuicConnectError` 已有 `QuicConnectPhase::VersionNegotiation` + `offered_version`
  (当前写死 v1,QuicConnection.cpp:671/686)。
- Retry + integrity tag 创建/校验完整(src/quic/QuicCrypto.h:29)。
- 头部解析版本分类(version 0 → VN 包;!v1 → UnsupportedVersion)在
  `quic_parse_packet_header`:src/quic/QuicTransportCodec.cpp:165-176。

`kQuicVersion1` 硬编码全景(定义 include/fiber/quic/QuicProtocol.h:12):

| 位置 | 语义 |
|---|---|
| QuicPacketCodec.cpp:125 / :252 | VN 列表写入 / 长头编码默认版本 |
| QuicPacketProcessor.cpp:618 / :759 | 收包版本门禁(Initial / 逐包) |
| QuicTransportCodec.cpp:173 | 解析分类:v1 之外 → UnsupportedVersion |
| QuicUdpEndpoint.cpp:1815 / :2080 / :2268 | Initial 分发门禁 / 两处出包 header 构造 |
| QuicConnection.cpp:671 / :686 / :2402 / :2469 | connect_error / Retry 校验 / VN 拒收 |
| QuicConnection::Options(include/fiber/quic/QuicConnection.h:524) | **无 version 字段** |

密码学常量高度集中:src/quic/QuicCrypto.cpp:18-36(v1 salt、6 个标签、retry key/nonce)。
TLS 层传输参数扩展 `TlsExtensionType::QuicTransportParameters = 57`
(include/fiber/tls/handshake/TlsExtensionCodec.h:42),配置字段在
`TlsClientConfig`/`TlsServerConfig`(include/fiber/tls/TlsConfig.h:94/:160),
codec in/out 结构 `TlsClientHelloInput`/`TlsEncryptedExtensionsInput`
(include/fiber/tls/handshake/TlsHandshakeCodec.h:104/:194),CH/EE 提取各一处
(src/tls/handshake/TlsServerHandshakeEngine.cpp:274、Tls13ClientHandshake.cpp:381)。

## 5. 设计

### 5.1 版本参数化(S1)

新头 `include/fiber/quic/QuicVersion.h`(轻量,无重依赖):

- `struct QuicVersionSpec`:version、initial_salt(span)、key/iv/hp/ku 标签
  (string_view)、retry_key/retry_nonce(span)、transport_params_ext(u16)。
- constexpr 表(先只有 v1 行,S2 加 v2 行)+ `quic_version_spec(u32)` 查表
  (未知返回 nullptr)+ `quic_is_supported_version(u32)` + `kQuicSupportedVersions`
  (VN 列表数据源,S3 起来自 endpoint 配置)。
- `kQuicVersion1` 常量移入此头,`QuicProtocol.h` 转发 include,旧引用不断。

规则:

- **连接构造时定版本,生命周期内不变**:`QuicConnection::Options` 增加
  `std::uint32_t version = kQuicVersion1`;连接内经
  `QuicConnection::version_spec()`(唯一解析点,FIBER_ASSERT 查表命中)取 spec。
- 密码学公共函数显式收 `const QuicVersionSpec &`:
  `quic_derive_initial_secrets` / `quic_init_initial_crypto` / `quic_reinit_initial_crypto` /
  `quic_set_packet_protection_secret` / `quic_set_encryption_secret` /
  `quic_derive_next_key_pair` / retry tag 两个函数。
  不在 QuicCryptoState 里存版本指针——显式参数与现有测试直调形态兼容。
- 上表硬编码逐点收编为 `options_.version` / `conn.version()` / spec 引用。
- TLS 层保持"opaque 字节"原则:引擎不感知 QUIC 版本,配置加
  `quic_transport_params_type`(u16,默认 0x39),由 `QuicTlsSession` 按连接版本
  从 spec 填入;codec/提取/staging 各点跟随。扩展号不匹配即握手失败,这正是
  RFC 9369 防 transport parameter 跨版本混淆的设计,无需额外交验。

明确不做:per-packet 查表分支、虚函数派发、多版本并存。S1 完成后 v2 只是表里加一行。

### 5.2 服务端 VN(S3 前半)

- `quic_create_version_negotiation_packet` 版本列表来自 endpoint 的
  supported_versions(默认 `[v2, v1]`,按 D2);可掺 grease(见 5.5)。
- UnsupportedVersion 判定 = 不在 supported set(QuicTransportCodec.cpp:173 分类处)。
- 1200B 下限与 stateless 限速语义不变(v1/v2 同值)。

### 5.3 客户端版本回落(S3 主菜)

**位置:连接编排层(客户端 connect 驱动,Http3Client 侧),不在 QuicConnection
内原地换版本。** 理由:Initial secrets、TLS 状态、0-RTT 票据、retry token、CID
状态全部按版本绑定,原对象复用只会埋雷;重建新连接对象 + 新 CIDL 干净,且对上层
API 完全透明。同时规避已知 H3 client teardown UAF(feature/fiber-lib-h3-client-teardown-uaf.md):
VN 只在握手前、无已认证包时被接受(现有状态门),回落走既有 fail→destroy 路径。

流程:

1. `handle_version_negotiation` 校验通过后,把 VN 版本列表带回
   (`QuicConnectError` 增载荷或连接查询接口),fail 为 `VersionNegotiation`。
2. 编排层按 `列表 ∩ supported_versions` 取客户端优先序(默认 `[v2, v1]`,D1)第一个。
3. 反欺骗延迟:≥3×PTO(D3,RFC 9000 §6.2.1;实现为常量因子可覆盖,默认遵循)。
4. 新连接对象、新 CIDL、**不带**旧 retry token(与签发版本绑定)、**不复用**跨版本
   session ticket(`QuicClientCacheKey` 增加版本维度)重发 connect。
5. 回落次数上限默认 1,防振荡;无交集 → 维持 NotSupported 失败。

丢弃矩阵(前三项已实现,补齐测试):列表含 offered version → 丢弃;列表空/长度非
4 倍数 → 丢弃;已有已认证包 → 丢弃;无交集 → 失败;重复 VN → 只处理首个。

### 5.4 TLS/QUIC 胶水

`QuicTlsSession` 构造时绑定 `connection.version_spec()`,staging
`quic_transport_params_type = spec.transport_params_ext`
(src/quic/QuicTlsSession.cpp:303/:397 两个配置装配点)。TLS 引擎其余不动。

### 5.5 grease(D4,RFC 8999)

- 服务端 VN 列表可掺入 `0x?a?a?a?a`(随机 4 位十六进制每字节形如 0x?a),默认掺 1 个。
- 客户端 grease 探测(可选,发送 grease 版本 Initial 验证对端回 VN)列为 S4 项,
  默认关闭、仅测试通道使用。
- 解析侧:grease 版本自然落入 UnsupportedVersion 分类,无需专门处理。

### 5.6 配置与可观测性

- 服务端/客户端 options 各加有序 supported_versions(默认见 D1/D2)。
- `QuicConnection::version()` 暴露最终版本;`QuicConnectError.offered_version` 记录
  每次尝试的版本与回落轨迹。
- counters:VN sent / rate-limited / client received / accepted / dropped(按原因)/
  version-restart 次数。

## 6. 测试与验证

- **KAT 纪律(硬性)**:v2 全部新常量以 RFC 9369 原文逐字节核对后录入;同时用
  python hashlib 流水线(沿用 TLS 02 的"原文重算、禁手抄"纪律)生成 v2 Initial
  secrets / retry tag / key update 向量,常量抄错测试即红。上游
  (quiche/ngtcp2)v2 向量如可得则交叉验证。
- 单测:VN 构造/解析往返(多版本 + grease)、非法 VN 丢弃矩阵、<1200B 与限速不发、
  回落选版本优先级、跨版本 0-RTT/token 拒用、token 版本校验、版本 spec 查表。
- 自驱端到端:v2↔v2 全握手+数据;client `[v2,v1]` ↔ v1-only server → VN → 回落成功;
  client v1 ↔ `[v2,v1]` server 直连 v1;双版本服务端接纳 Initial(v2) 不走 VN。
- interop:ngtcp2/quiche v2(尽力项);现有 curl v1 interop 回归不退。
- fuzz:corpus 增补 version=0 VN 包与 v2 长头样例。
- 每步出口:全量 ctest + ASan 配方 + `./run_tidy.sh` 零告警。

## 7. 风险与核对项

1. RFC 9369 常量逐项对照原文(salt、retry 静态值、`0x3a` 扩展号、`quicv2 *` 标签
   拼写)——KAT 兜底。
2. VN 无认证:off-path 伪造 → 反欺骗延迟 + 现有状态门已覆盖主要面。
3. 放大面:VN 应答已走 stateless 限速,多版本列表不改变限速语义。
4. 已知 H3 client teardown UAF 不因回落路径扩大(回落发生在握手前)。
5. 0-RTT/session cache 与 retry token 的版本隔离(5.3 步骤 4)必须落实,
   否则跨版本重放静默失败。

## 8. 分阶段落地

| Slice | 内容 | 出口判据 |
|---|---|---|
| **S1** 版本参数化 | QuicVersionSpec 表 + 硬编码收编 + Options.version | 纯重构,v1 行为零变化,全量绿。**已完成(2026-11-23)** |
| **S2** v2 常量 | v2 行入表(含 Type 位)+ RFC 常量公式化验证 + KAT + version_information TP + 服务端按 Initial 版本建连接 + v2↔v2 自驱全握手(含 Retry) | v2↔v2 握手绿,KAT 绿。**已完成(2026-11-23)** |
| **S3** 协商闭环 | 服务端多版本 VN 列表 + 客户端回落 + RFC 9368 防降级状态机 + token/ticket 版本隔离 + 测试矩阵 | 三种端到端场景绿。**已完成(2026-11-23)** |
| **S4** 收尾 | grease、可观测 counters、H3 客户端协商循环接入、interop、fuzz corpus、文档收尾 | 全绿收口。**已完成(2026-11-23)** |

S4 实施记录:

- **grease(D4)**:服务端 VN 应答在 Offered Versions 后追加一个随机
  `0x?a?a?a?a` 条目(RFC 9000 §6.3,`quic_random_grease_version()`;0x?a?a?a?a
  = 每字节低半字节为 a)。客户端选择器天然跳过 grease;客户端 grease 探测以测试
  形态覆盖(未知/grease 版本 Initial → 服务端回 VN,既有测试矩阵)。
- **可观测**:`version_negotiation_sent_count()`(服务端)/
  `version_negotiation_received_count()`(客户端分发点)。
- **H3 客户端协商接入(D1 落地)**:`Http3ClientConnection::connect_negotiating
  (slot, client, options)` 静态协程 —— 每次尝试在调用方持有的 optional 槽位重建
  连接(fresh identity,`fail_connect` 已内置 wait_closed 拆除),按
  `Http3ClientConnectOptions.quic_version_preference`(默认 **[v2, v1]**)顺序尝试,
  VN 相位触发 `quic_select_negotiated_version` 回落;直接 `connect()` 行为不变(v1)。
  `Http3ServerOptions.quic_supported_versions`(0=端点默认 {v1,v2})透传到分片
  endpoint 的 ServerAdmissionOptions。
- **fuzz corpus**:quic_codec_fuzzer 增补 4 种子(hdr_version_negotiation、
  hdr_v2_initial/handshake/retry),25 runs 回放绿;endpoint fuzzer 的 v2 hello
  种子须走 seedgen,列为后续项。
- **interop**:本机 curl 8.23(ngtcp2 1.25,具备 v2)不暴露 QUIC 版本选择、无
  ngtcp2 客户端样例 —— 记为本地受阻;双版本矩阵(v2 直连、v1-only 回落、v1 直连)
  由自驱测试覆盖。ngtcp2/quiche interop 待有可强制版本的对端时补验。
- **明确不做(维持 S2 定谳)**:兼容协商(RFC 9368 §2.3)。

## 10. 收官状态(2026-11-23)

S1-S4 全部完成:QUIC v1/v2 双版本互通、不兼容版本协商闭环(VN 回落 + 防降级 +
版本隔离)、H3 客户端协商接入、grease 与可观测。后续可选项:兼容协商(省一 RTT,
需原地换版本)、endpoint fuzzer 的 v2 hello 种子、ngtcp2/quiche 真机 interop、
VN 列表掺 grease 的配置化开关。

**D3 修正(2026-11-23,RFC 核对)**:RFC 9000 §6.2.1 **不存在** 3×PTO 反欺骗延迟 ——
原文将版本协商机制整体委托给 RFC 9368。9368 的防欺骗 = ①回落连接忽略一切后续 VN
(§4,`Options.version_negotiation_reacted`);②经认证的 version_information
"会同选择"校验(§4,`quic_version_negotiation_consistent` 纯函数);③§8 v1-only
服务端缺省回退。无人为延迟,直接实现全部三条。

S3 实施记录:

- **per-endpoint `supported_versions`**(QuicUdpEndpoint::Options,默认 {v1,v2} 可收窄
  v1-only;init 校验查表命中且无重复):VN 应答列表、Initial 准入门禁、服务端 VI
  Available Versions 三处统一取该列表;全局 `kQuicSupportedVersions` 删除。
- **客户端回落**:`handle_version_negotiation` 存列表(拷贝,截断 8 条)+ reacted
  忽略 + 列表含 offered version 丢弃(既有);`version_negotiation_list()`/`Options.
  version_preference(_count)`/`quic_select_negotiated_version()`;驱动模式 = 构造层
  循环重建连接(测试 connect_negotiating 为参考实现,见 QuicClientTest)。
- **防降级**:`quic_version_negotiation_consistent(preference, negotiated,
  server_available, vi_present, reacted)` 纯函数覆盖 §4 全矩阵 + §8 缺省;QuicTlsSession
  在 apply_peer_transport_params 调用,失配 → VERSION_NEGOTIATION_ERROR。
- **版本隔离(RFC 9369 §5)**:QuicAddressToken 明文内嵌 version(4B),创建/校验
  双侧签名加 version,跨版本 → Invalid(仅损失地址验证,服务端回 Retry);
  QuicClientCacheKey 增 version 字段(Http3ClientConnection::cache_key 填 quic 版本)。
- **测试**:回落闭环(v2→v1-only server→Established@v1,含 §8 路径 + retry)、
  reacted 忽略、VN 列表带出、一致性矩阵(含降级攻击反例)、跨版本 token 拒收。
- **明确未做**:H3 客户端(Http3ClientConnection)自身的协商循环 —— 其 quic_ 成员被
  control/gate 按引用持有,回落须在构造层循环重建整个 H3 连接,与连接池语义耦合,
  列为 S4 独立项;接入前 H3 默认保持 v1,不受影响。

S2 实施记录:QuicVersion.h v2 行 + `quic_long_header_type_bits()`;解析/编码全链
spec 化(parse_long_header、quic_init_packet_header 加 spec 参数、retry/0-RTT 编
码点);endpoint 两处连接构造按 Initial 版本盖章;`QuicVersionInfo` TP 编解码+
结构性校验,`fill_version_information()`(v2 连接发送:client [v2]、server=
kQuicSupportedVersions),QuicTlsSession 语义校验(Chosen≠连接版本 →
VersionNegotiationError);KAT:QuicCryptoTest A.1/A.4/A.5 四测 + QuicVersionTest
v2 行钉死 + QuicTransportCodecTest v2 四类型位 + QuicTransportParamsCodecTest VI
六测 + QuicClientTest `CompletesV2LoopbackHandshakeAfterRetry`(完整 v2 连接:
retry + VI 双向 + 握手确认)。TLS 扩展号线程化已回退(RFC 无此项)。

## 9. S1 变更清单(已实施,2026-11-23)

- 新增 `include/fiber/quic/QuicVersion.h`:spec 表(v1 行)+ `quic_version_spec()` /
  `quic_is_supported_version()` / `kQuicSupportedVersions` / `kQuicV1Spec`(测试直调
  句柄);`kQuicVersion1` 迁入,`QuicProtocol.h` 转发 include。
- `QuicConnection::Options.version`(默认 v1)+ `version()` / `version_spec()`
  (唯一解析点,FIBER_ASSERT 查表命中)。
- QuicCrypto.cpp 删 file-local salt/labels/retry 静态常量(client/server in 标签保留,
  版本无关);8 个公共派生函数显式收 `const QuicVersionSpec &`。
- 硬编码收编:QuicPacketCodec(VN 列表循环化、retry 创建按 spec 版本解析、长头编码
  取 connection.version())、QuicPacketProcessor ×2、QuicTransportCodec 分类点、
  QuicUdpEndpoint ×3、QuicConnection ×6。
- TLS 层:`TlsClientConfig`/`TlsServerConfig`/`TlsClientHelloInput`/
  `TlsEncryptedExtensionsInput` 增 `quic_transport_params_type`(默认 0x39);CH/EE
  编码 ×2、CH/CH2/EE 提取 ×3、staging ×2、QuicTlsSession 装配 ×2 全部跟随。
- 测试:tests/fuzz 直调密码学函数的 ~75 处补 v1 spec 参数;新增 QuicVersionTest.cpp
  (查表命中/未命中、v1 常量逐项钉死、supported 列表一致性)。
- 实施中发现的额外收编点(原清单外):QuicPacketProcessor.cpp:241(key update)、
  QuicTlsSession.cpp:458(set_encryption_secret)。
- 顺手清零的存量 tidy 发现(非 S1 引入,闭包扩大带出):TlsQuicHandshakeTest 5 处
  小写字面量后缀、IntrusiveListTest 9 处 designated-init(clang-tidy 20 新检查)、
  IntrusiveList.h unlink_self/node_or_null 两处 analyzer 误报(环形链 containerof
  指针运算失跟,带理由 NOLINT;该文件既有 FP 前科)。
- 出口验证:3058/3058 ctest 绿、run_tidy exit 0(0 findings)、build-fuzz 独立树
  构建绿、6 个 QUIC fuzzer corpus 回放绿。

---

# 11. 兼容版本协商(RFC 9368 §2.3 / RFC 9369 §4.1)

2026-11-23 立项,方案定稿。

## 11.1 已拍板决策

| # | 决策 |
|---|------|
| C1 | 兼容模式客户端 **v1 首发** + Available=[v2, v1](RFC 9368 §2.5 最优策略:对 v1-only 与双版本对端均零额外 RTT);v2 首发降级为可选策略 |
| C2 | 服务端切换偏好默认 **[v2, v1]**:客户端 Available 含 v2 即切 v2 |
| C3 | 0-RTT 与切换相遇即拒(服务端拒绝 early data,客户端切换后停发 EarlyData;RFC 9368 §2.2 允许转换丢弃 v1 0-RTT) |
| C4 | 兼容模式默认开启(与 D2 精神一致);不兼容 VN 回落保留为兜底,两者互斥 |

## 11.2 核心设计

- **版本跃迁原语** `QuicConnection::transition_version(target)`:S1 定谳修正为
  "Initial 阶段内、单次、服务端发起、客户端镜像";断言钉死(状态/次数/方向/目标 ∈ 偏好集)。
- **双 Initial 密钥纪元**:legacy Initial 读密钥槽(版本标签);读路径按长头 Version
  字段确定性分派;服务端 legacy 读密钥在"首个新版本 Handshake 认证成功"后丢弃
  (§4.1),客户端对称同规则。
- **服务端决策点** = 客户端传输参数应用回调内(先于首次 set_secret 导出 → 新版本
  密钥自然带 v2 标签);顺序以断言钉死。选择 = 服务端偏好 ∩ 客户端 Available。
- **客户端触发** = 首个异版本长头(∈ 偏好集);Handshaking 期收包门禁放宽为
  "版本 ∈ 偏好集",握手确认后回严格门禁。
- **VI 语义**:客户端 v1 也发送(Chosen=原版本,Available=偏好序);服务端
  Chosen=协商版本;**服务端校验修正:Chosen == 原版本**(S2 引入的检查按连接版本,
  兼容切换后必炸,本项一并修)。
- **TP 重暂存**:服务端 `local_transport_params_` 在跃迁时重建(VI Chosen 更新);
  客户端 TP 已随 v1 首飞发出,不重暂存。
- Retry 恒原版本(决策点晚于 Retry 流程);token/ticket 隔离自动满足(跃迁后
  version()=协商版本)。

## 11.3 分片

| Slice | 内容 | 出口判据 |
|---|---|---|
| **CS1** 跃迁基元 | 双 Initial 纪元 + transition_version + 不变式断言 + Chosen==原版本修正 | 纯机制,无 wire 变化,全量绿 |
| **CS2** 服务端切换 | 决策点 + 导出顺序断言 + TP 重暂存 | v1 首发被切 v2,零 RTT |
| **CS3** 客户端镜像 | 门禁放宽 + 触发切换 + 0-RTT 拒 + legacy 丢弃时机 | 全矩阵绿 |
| **CS4** 策略与收尾 | C1 默认策略翻转、H3 接入、counters、fuzz、文档 | 收官 |

## 11.4 兼容协商收官(2026-11-23)

| Slice | 提交 | 内容 |
|---|---|---|
| CS1 | 1095e563 | 跃迁基元(双 Initial 纪元 + transition_version + Chosen 校验) |
| CS2 | af848254 | 服务端切换(TP 回调决策 + 引擎重绑 + 客户端最小镜像) |
| CS3 | 84559b7f | 客户端收尾(门禁相位 + 0-RTT 停发 + 三 bug:ODCID 派生/引擎 cfg 副本/Chosen 角色分) |
| CS4 | (本次) | C1 默认策略翻转 + 计数器 + 收官 |

CS4 记录:**C1 落地** —— `connect_negotiating` 改为从偏好集**最老版本**首发
(RFC 9368 §2.5:最可解析的 original + 降序 Available),H3 默认路径(v1 +
Available=[v2,v1])对双版本服务端零 RTT 切 v2、对 v1-only 服务端单次完成,VN 回落
仅对拒绝 v1 的对端触发;`RoundTripsStreamingRequestAndResponse` 断言默认协商结果
为 v2。**可观测**:`compatible_version_switch_count()`。明确未做:endpoint/network
fuzzer 的"VI 广告首飞"种子(需 handshake 级 harness,与 S4 的 v2 hello 种子同因
延后)、ngtcp2/quiche 兼容协商真机 interop(本地无版本可选对端)。

最终能力矩阵:双版本原生(v1/v2)、不兼容协商(VN 回落 + 防降级 + 版本隔离)、
**兼容协商(v1 首发零 RTT 切换 + 0-RTT 相遇即拒 + Retry 跨切换)**,H3 默认启用。
