# TLS 模块全面审计与优化清单

> 审计日期：2026-12-24
>
> 审计范围：本项目全部 TLS 相关实现（约 80 个文件、约 19,800 行），按核心连接与记录层（`TlsConnection`/`TlsTicketService`/`TlsRecord*`）、加密原语与密钥调度（`TlsCryptoPrimitives`/`TlsSecret`/`Tls12KeySchedule`/`Tls13KeySchedule`/`TlsKeyExchange`/`TlsSignature`/`TlsCertificate`）、编解码与 Transcript（`TlsCursor`/`TlsCipherSuites`/`TlsExtensionCodec`/`TlsHandshakeCodec`/`TlsHandshakeMessage`/`TlsSuitePreference`/`TlsTranscript`）、握手状态机与引擎（`TlsHandshakeContext`/`TlsClientHandshake*`/`TlsServerHandshake*`/`Tls12*`/`Tls13*`）、网络/QUIC/HTTP 集成层（`TlsStreamFd`/`TlsTcpStream`/`TlsParams`/`TlsCredential`/`TlsServerHandshakeConfig`/`TlsClientStaging`/`QuicTlsSession`/`Http*Tls*`/`TlsAlpn`）五个域逐文件审查并交叉验证。
>
> 核验的优秀基线：
> - 全部实现无 C++ 异常、无 `std::function`，仅 `TlsKeyExchange` 使用虚函数；
> - TCP 稳态读路径（`TlsStreamFd` + `TlsRecordFramer` + `TlsConnection`）实现就地 AEAD 解密与 `IoBuf::retain_slice` 零拷贝明文交付，空闲连接自动释放 `inbound_`；
> - 握手引擎生命周期与稳态完全解耦（TCP 驻留握手协程帧、QUIC 驻留 `unique_ptr`，握手完成即销毁，不滞留稳态）；
> - `TlsTranscript` 直接内嵌 BoringSSL POD `SHA256_CTX`/`SHA512_CTX`（零堆分配、`snapshot_digest` 栈拷贝）；
> - `TlsTicketService` 采用不可变 Key Ring + `EVP_AEAD_CTX` 无锁只读，支持多 EventLoop 零同步复用；
> - 整个 `TlsHandshakeCodec` / `TlsExtensionCodec` 零堆分配，解码输出全部为借用 `span` / `string_view`。
>
> 状态：🔴 HIGH（#1–#10）已于 2026-12-24 全部修复并补齐单元测试回归；🟠 MEDIUM（#11–#22）与 🟡 LOW（#23–#24）待排期。

---

## 进度总览

| 编号 | 级别 | 类别 | 摘要 | 状态 |
|---|---|---|---|---|
| #1 | 🔴 HIGH | 崩溃/DoS | `Tls13KeySchedule::expand_label` `info[255]` 导致合法 236~255 B `ticket_nonce` 触发 `FIBER_ASSERT` 崩溃 | ✅ 已修复 |
| #2 | 🔴 HIGH | 死锁 | `TlsHandshakeContext::step()` 在跨记录消息重组后未继续消费 `reassembly_` 剩余消息，导致握手死锁 | ✅ 已修复 |
| #3 | 🔴 HIGH | 正确性 | 4 个握手状态机 `feed12()`/`feed13()` 截断 24-bit 长度高字节（`>= 64 KiB` 证书链算错 Transcript Hash）且忽略 `t12_.update` OOM | ✅ 已修复 |
| #4 | 🔴 HIGH | 崩溃/安全 | `TlsPrivateKey::parse_der` 与 `TlsCertificate::parse_raw` 未拒绝 DSA/X25519，后续 `key_kind()` 触发 `FIBER_PANIC` | ✅ 已修复 |
| #5 | 🔴 HIGH | 协议/互操作 | 客户端 PSK + HRR 的 CH2 Binder 遗漏 `MessageHash(CH1) \|\| HRR`，且换哈希族未撤回 PSK | ✅ 已修复 |
| #6 | 🔴 HIGH | 安全 | TLS 1.3 服务端 `try_accept_psk()` 未检查 mTLS 配置，允许 PSK 复用绕过 `require_client_cert` | ✅ 已修复 |
| #7 | 🔴 HIGH | 内存越界 | `Tls13ServerHandshake` NST 编码传入整个 `scratch_`（而非前半段 `cap`），与后半段 ticket 存在重叠写隐患 | ✅ 已修复 |
| #8 | 🔴 HIGH | 正确性/接口 | `TlsServerHandshakeConfig::set_protocol_versions` 与 `set_client_certificate_mode(None)` 逻辑错误 | ✅ 已修复 |
| #9 | 🔴 HIGH | 编码截断 | `TlsHandshakeCodec` 4 处编码器存在 `uint16_t` 扩展总长静默截断，CH ALPN 存在 `uint8_t` 截断 | ✅ 已修复 |
| #10 | 🔴 HIGH | 悬垂/空指针 | `Tls13ServerHandshake::resumed_alpn_` 借用 `thread_local` 跨 HRR 悬垂；`Tls12ServerHandshake` 未判 `minter_->mint != nullptr`；`QuicTlsSession` 吞掉畸形 NST 错误 | ✅ 已修复 |
| #11 | 🟠 MEDIUM | 热路径写内存 | `TlsConnection::emit_sealed` + `TlsStreamFd::seal_write_batch` 每 record 单独分配且 16,422 B 溢出 16 KiB size class | ✅ 已修复 |
| #12 | 🟠 MEDIUM | 并发握手内存 | `scratch_[32 KiB]` + `open_scratch_[18 KiB]` 持久内嵌在引擎，单并发握手占 65~73 KiB | ✅ 已修复 |
| #13 | 🟠 MEDIUM | 握手内存/布局 | 握手状态机提前内嵌互斥的 `state_` + `quic_result_`（~3 KiB）；QUIC 模式下 `TlsHandshakeContext` 冗余 20 KiB TCP 成员；`hello_.ch` 与杂项成员滞留 | ⬜ 待修复 |
| #14 | 🟠 MEDIUM | 稳态内存/读热路径 | `TlsStreamFd`（~2.46 KiB）与 `QuicTlsSession`（~656 B）内联 511 B `alpn_+sni_` 及冗余状态；`read_inbound` 遇 `WouldBlock` 预分配；`message_buf_` 永不释放 | ⬜ 待修复 |
| #15 | 🟠 MEDIUM | 握手内存/CPU | `TlsTranscript12` 对所有 TLS 1.2 握手无条件 `malloc(16 KiB+)` 并拷贝全量握手消息（仅 mTLS 需要） | ⬜ 待修复 |
| #16 | 🟠 MEDIUM | 加密 CPU/分配 | `TlsCryptoPrimitives` NIST ECDH 每次握手多 6 次堆分配；`TlsKeyExchange` 每握手 `new/delete` 120~144 B 对象 | ⬜ 待修复 |
| #17 | 🟠 MEDIUM | 加密 CPU/分配 | `TlsSignature` 每次 RSA/ECDSA 签/验通过 `EVP_Digest*` 产生 4 次堆分配与上下文拷贝 | ⬜ 待修复 |
| #18 | 🟠 MEDIUM | 加密 CPU | `Tls12KeySchedule::prf()` 每轮重建/销毁 704 B `HMAC_CTX` 并 3 次拷贝 seed | ⬜ 待修复 |
| #19 | 🟠 MEDIUM | 加密 CPU/布局 | `TlsKeySchedule13` 三阶段密钥并存（156 B -> 58 B）、运行时重复算 `Hash("")` 与 `HKDF-Extract(0,0)`；服务端 PSK 多算 3 次 Extract 与无条件派生 early secret | ⬜ 待修复 |
| #20 | 🟠 MEDIUM | 握手发包/QUIC | 握手 flight 未合帧（明文 2 次 alloc/msg，1.3 加密 4~5 次 seal）；`QuicTlsSession::on_quic_add_data` 每消息独立分配；服务端 transport params 二次解析 | ⬜ 待修复 |
| #21 | 🟠 MEDIUM | 异常安全/UB | `noexcept` PEM 解析内调用可抛异常 `std::string`/`std::vector`；`sk_X509_push` 未检 OOM；`TlsTranscript12` 整数溢出/空 `memcpy` UB；`TlsAlpnList` 伪 `noexcept` move | ✅ 已修复 |
| #22 | 🟠 MEDIUM | 密钥卫生 | 多处私钥/共享密钥/主密钥/traffic keys 释放前或错误路径未擦除（`TlsKxShared`/`TlsTrafficKeys`/`TlsConnectedState`/PEM 解码/1.2 回退） | ✅ 已修复 |
| #23 | 🟡 LOW | 协议边界 | 若干 RFC 解码与状态机边界（ALPN 0 长度 + `memcmp` UB、SNI/PSK/KeyShare/RI 校验、fork 前 CCS、QUIC 回调次序、1.3 密钥边界尾随字节、票据回退契约不一致） | ✅ 已修复（#23.4 票据暂保持不变） |
| #24 | 🟡 LOW | 布局/微优化/清理 | 删除死文件 `TlsSessionOps.h`；压缩 `TlsClientHello`/`TlsCertificate`/`TlsReadCursor` 填充与冗余字段；修复 `this->~T()` 移动赋值 UB；清理重复代码与微开销 | ✅ 已修复 |

---

## 🔴 HIGH（正确性、崩溃、死锁与安全缺陷）

### #1. 合法 236~255 B `ticket_nonce` 触发 `FIBER_ASSERT` 进程崩溃（远端 DoS）
位置：`src/tls/crypto/Tls13KeySchedule.cpp:42-44,280-288`（入口：`src/quic/QuicTlsSession.cpp:1111`）

`tls13_resumption_psk()` 按 RFC 8446 §4.6.1 允许 `nonce.size() <= 255`，但内部调用的 `expand_label()` 使用固定栈数组 `std::uint8_t info[255]` 并断言：
```cpp
FIBER_ASSERT(2 + 1 + kTls13LabelPrefix.size() + label.size() + 1 + context.size() <= 255);
```
对于 `"tls13 resumption"`（前缀 6 B + 标签 10 B），总长为 `20 + nonce.size()`，一旦对端在 `NewSessionTicket` 中发送 236~255 字节的合法 `ticket_nonce`，客户端在 `QuicTlsSession::handle_new_session_ticket` 派生 PSK 时直接触发 `FIBER_ASSERT` 终止进程。

**修复方向**：将 `expand_label()` 中的 `info` 容量扩大至 `514`（RFC 8446 `HkdfLabel` 理论上限：`2 + 1 + 255 + 1 + 255`），并修正对应断言上限。

> ✅ **已修复 2026-12-24**：将 `expand_label()` 中 `info` 容量扩至 `kMaxHkdfLabelLen = 514` 并同步断言上限；新增 `Tls13ResumptionPsk.SupportsMaxRfcTicketNonceLengths` 回归单测覆盖 0/236/255 B `ticket_nonce`（SHA-256 与 SHA-384）。

---

### #2. 跨 Record 握手消息重组后遗留消息导致握手死锁
位置：`src/tls/detail/TlsHandshakeContext.cpp:93-114,417-459`

当 `reassembly_` 已缓存上一条跨记录消息 A 的前半段（如 >16 KiB 的 `Certificate`），随后到达的 record 2 同时包含 A 的尾部与完整消息 B（如 `CertificateVerify` + `Finished`）：
1. `extract_message()` 将 record 2 剩余全部字节追加进 `reassembly_`，并令 `current_off_ = plain_len_`；
2. 仅从 `reassembly_` 取出消息 A（`message_len` 字节）拷贝到 `message_buf_`，消息 B 仍留在 `reassembly_` 中，随后置 `plain_len_ = message_len; current_off_ = message_len;`；
3. 下一次调用 `step()`（`:93-110`）仅判断 `if (has_current_ && current_off_ < plain_len_)`，条件为假，于是直接清空 `current_` 并调用 `reader_.next()`，**完全忽略非空的 `reassembly_`**；
4. 若对端已在等待我方响应，`reader_.next()` 返回 `NeedMore`，握手永久死锁。

另外，`:211-218` 的 `Sealed12` 空明文 `Handshake` 记录直接调 `extract_message()`（缺少 `plain_len_ > 0` 保护），会触发 0 字节 `append_fragment`；`:449` 使用 `reassembly_.consume(take)` 而非 `consume_and_compact(take)`（与 `quic_step()` `:521` 不一致）。

**修复方向**：在 `step()` 循环头部同时检查 `reassembly_.readable_bytes() > 0`（或将 `extract_message` 拆分为"先从 `reassembly_` 排干完整消息，再处理 `current_`"），并补齐跨记录多消息回归测试；顺带修复 `Sealed12` 空明文分支与 `consume_and_compact`。

> ✅ **已修复 2026-12-24**：`TlsHandshakeContext::step()` 入口增加 `reassembly_.readable_bytes() > 0` 判断，`extract_message()` 改用 `consume_and_compact()`，`Sealed12` 空明文分支直接返回 `NeedMore`，`append_fragment()` 对空 span 提前返回；新增 `TlsHandshakeContextRecordMode.ReassembledMessageFollowedByTrailingMessagesInSameRecord` 与 `Sealed12EmptyHandshakeFragmentIsIgnored` 回归测试。

---

### #3. 全部 4 个握手状态机 `feed12()`/`feed13()` 截断 24-bit 消息长度高字节
位置：
- `src/tls/handshake/Tls12ClientHandshake.h:112-118`
- `src/tls/handshake/Tls13ClientHandshake.h:145-151`
- `src/tls/handshake/Tls12ServerHandshake.h:122-128`
- `src/tls/handshake/Tls13ServerHandshake.h:148-154`
- `src/tls/handshake/Tls13ServerHandshake.cpp:316`（`verify_psk_binder` 同样硬编码 0）

4 处重构 4 字节握手头时都将第 2 字节硬编码为 `0`：
```cpp
const std::array<std::uint8_t, 4> header{
    static_cast<std::uint8_t>(type), 0,
    static_cast<std::uint8_t>(body.size() >> 8),
    static_cast<std::uint8_t>(body.size())};
```
但引擎允许 `Certificate` 消息最大达 `kMaxCertificateMessage = 100 KiB`。任何 `>= 64 KiB` 的证书链（多中间 CA 或带大扩展/PQ 证书）都会静默算错 Transcript Hash，导致 `CertificateVerify`/`Finished` 验签失败。同时 `feed12()` 用 `(void) t12_.update(...)` 丢弃了底层 `realloc` OOM 返回值。

**修复方向**：在 `TlsTranscript13` / `TlsTranscript12` 上统一提供 `update_message(TlsHandshakeType type, std::span<const uint8_t> body)`，正确写入 `body.size() >> 16` 并向上传播 `update()` 错误，同时消除 4 处重复代码。

> ✅ **已修复 2026-12-24**：在 `TlsTranscript13`/`TlsTranscript12` 新增 `update_message()` 正确编码 24-bit 长度并校验上限（同时修复 `TlsTranscript12::update` 空 span 与先验长度检查），4 个握手状态机统一委托 `update_message()`、`feed12()` 返回 `bool` 向上传播失败，并修复 `Tls13ServerHandshake::verify_psk_binder()` 的高字节编码；新增 `TlsTranscriptMessage.Encodes24BitLengthForMessagesOver64KiB` 与 `RejectsBodyExceeding24BitLimit` 回归测试。

---

### #4. 解析期接受不支持的密钥类型 -> `key_kind()` 触发 `FIBER_PANIC` 崩溃
位置：`src/tls/crypto/TlsSignature.cpp:153-166,249-269`；`src/tls/crypto/TlsCertificate.cpp:166-181,239-247`

BoringSSL 的 `d2i_AutoPrivateKey` 与 `X509_parse_from_buffer` 均会解析 `EVP_PKEY_DSA` 和 `EVP_PKEY_X25519`：
- `TlsPrivateKey::parse_der` 未校验 `EVP_PKEY_id(pkey)` 是否属于支持的 RSA/ECDSA(P-256/P-384)/Ed25519；
- `TlsCertificate::parse_raw`（头文件 `TlsCertificate.h:57` 明确承诺对不支持的密钥类型返回 `Invalid`）同样未校验，且 `public_key()` 直接透出；
- 后续在套件选择（如 `TlsServerHandshakeShared.cpp:59`）或证书验签路径调用 `key_kind()` 时会直接命中 `FIBER_PANIC("unsupported private key type")` 杀进程。
- 此外 `TlsPrivateKey::parse_der`（`:253-254`）未检查 `cursor == der.data() + der.size()`，会静默接受尾部垃圾字节。

**修复方向**：在 `TlsPrivateKey::parse_der` 和 `TlsCertificate::parse_raw` 解析成功后立即校验密钥类型（仅放行 RSA、EC P-256/P-384、Ed25519）并检查 DER 无尾随字节，非法时返回 `IoErr::Invalid`。

> ✅ **已修复 2026-12-24**：在 `TlsPrivateKey::parse_der` 中校验密钥类型为 RSA/EC/Ed25519、校验长度不超 `LONG_MAX` 且 DER 无尾随字节；在 `TlsCertificate::parse_der` 与 `TlsCertificate::public_key()` 中拒绝不支持的公钥类型（保留对 EC 含 P-521 证书的解析兼容）；新增 `TlsSignatureParse.RejectsUnsupportedKeyTypesAndTrailingDerBytes` 与 `TlsCertificateParse.RejectsCertificateWithUnsupportedSubjectKeyType` 回归测试。

---

### #5. 客户端 PSK + HRR 的 CH2 Binder 哈希不符合 RFC 8446 §4.2.11.2
位置：`src/tls/handshake/Tls13ClientHandshake.cpp:230-244`；`src/tls/handshake/TlsClientHandshakeShared.cpp:114-136`

收到 `HelloRetryRequest` 后，`Tls13ClientHandshake::start_hello_retry_request()` 构造 CH2 并调用 `tls_client_backfill_psk_binder(*sched_, hello_)`：
1. `tls_client_backfill_psk_binder` 每次都初始化全新 `TlsHash`，仅哈希 `hello.ch[0..binder_off)`（即 `Truncate(CH2)`），**缺失了 `MessageHash(Hash(CH1)) || HRR` 前缀**，会导致所有 RFC 8446 兼容服务端（含本项目自身 `Tls13ServerHandshake`）返回 `decrypt_error`；
2. 若 HRR 选中的套件哈希算法与 `session_->suite` 不同，客户端未按 RFC 8446 §4.1.4 撤回 PSK 扩展。

**修复方向**：CH2 回填 binder 时应从已吸收 `MessageHash(Hash(CH1)) || HRR` 的 `t13_` 快照（`fork()`）继续吸收 `Truncate(CH2)`；并在 HRR 切换不同哈希族套件时停止携带 PSK 扩展。

> ✅ **已修复 2026-12-24**：`tls_client_backfill_psk_binder()` 增加可选 `const TlsTranscript13 *base` 参数，在 HRR 路径下从已包含 `MessageHash(Hash(CH1)) || HRR` 的 `t13_` fork 后追加 `Truncate(CH2)` 计算 binder；HRR 切换不同哈希族套件时将 `psk_offered_` 置 `false` 撤回 PSK；新增 BoringSSL 互操作回归测试 `TlsClientHandshake13Psk.HrrSameHashResumesWithValidCh2Binder` 及 `HrrDifferentHashDropsPskInCh2`。

---

### #6. TLS 1.3 服务端 mTLS 场景下 PSK 复用可绕过客户端证书校验
位置：`src/tls/handshake/Tls13ServerHandshake.cpp:178-278,616,742`（对比 `Tls12ServerHandshake.cpp:126`）

`Tls12ServerHandshake::try_resume_12()` 在 `cfg_.client_trust != nullptr` 时拒绝会话复用（强制走完整握手以执行 mTLS），但 `Tls13ServerHandshake::try_accept_psk()` 从未检查 `cfg_.client_trust` / `cfg_.require_client_cert`：当服务端启用 mTLS 且 `require_client_cert == true` 时，只要客户端携带有效票据，服务端接受 PSK 后会跳过 `CertificateRequest`，最终以空的 `peer_chain` 完成握手。

**修复方向**：在 `try_accept_psk()` 中对齐 TLS 1.2 策略（`cfg_.client_trust != nullptr` 时直接拒绝复用，除非后续显式实现在票据中绑定并恢复客户端证书身份）。

> ✅ **已修复 2026-12-24**：在 `Tls13ServerHandshake::try_accept_psk()` 中当 `cfg_.client_trust != nullptr` 时返回 `PskOutcome::Reject`，强制回退完整握手以执行 `CertificateRequest`；新增 `TlsServerHandshake13Psk.MtlsServerRejectsPskResumption` 回归测试覆盖无证书拒绝（`CertificateRequired`）与带证书完整握手验证。

---

### #7. TLS 1.3 服务端 NST 编码传入重叠的 `scratch_` 跨度
位置：`src/tls/handshake/Tls13ServerHandshake.cpp:975,995,1007`

代码注释明确设计为“ticket 写入 `scratch_` 后半段 `[cap, 2*cap)`，NST 编码进前半段 `[0, cap)`”，但 `:1007` 调用：
```cpp
tls_encode_new_session_ticket_13(nst, {scratch_.data(), scratch_.size()})
```
传入了完整的 `scratch_.size()`（32 KiB）而非 `cap`（16 KiB）。当自定义 minter 产出较大 ticket 接近 `cap` 时，编码器会覆盖源 `nst.ticket` 所在后半段造成重叠写/数据损坏。

**修复方向**：将 `:1007` 改为 `{scratch_.data(), cap}`；顺带删除 `:971` 被 `:989` 立即覆盖的重复 `request.alpn` 赋值以及 `:908` 冗余的 `cfg_.quic == nullptr` 判断。

> ✅ **已修复 2026-12-24**：将 `tls_encode_new_session_ticket_13` 输出跨度收紧为 `{scratch_.data(), cap}`，并移除重复 `request.alpn` 赋值及 `handle_end_of_early_data` 冗余 `cfg_.quic == nullptr` 判断；新增 `TlsServerHandshake13Psk.OversizedMintedTicketCannotOverlapScratchOnNstEncode` 回归测试。

---

### #8. `TlsServerHandshakeConfig` 版本窗口与关闭 mTLS 语义错误
位置：`src/net/TlsServerHandshakeConfig.cpp:68-87`

1. `set_protocol_versions(min_version, max_version)`：头文件文档定义 `0` 表示“保留原值不变”，但实现先执行 `if (min_version > max_version || ...)`：
   - 合法调用 `set_protocol_versions(0x0304, 0)` 因 `0x0304 > 0` 被错误拒绝；
   - 原 `engine_->min_version == 0x0304` 时调用 `set_protocol_versions(0, 0x0303)` 通过检查并写入 `min = 0x0304 > max = 0x0303` 的非法倒挂窗口。
2. `set_client_certificate_mode(TlsClientCertificateMode::None)`：仅设置 `engine_->require_client_cert = false`，未置空 `engine_->client_trust`。由于服务端引擎以 `client_trust != nullptr` 决定是否下发 `CertificateRequest`，回调无法按 SNI 将全局 mTLS 降级为 `None`。

**修复方向**：先将 `0` 解析为当前 `engine_->min_version` / `engine_->max_version` 再校验 `resolved_min <= resolved_max`；`mode == None` 时同步清空 `engine_->client_trust = nullptr`。

> ✅ **已修复 2026-12-24**：`set_protocol_versions()` 先将 `0` 解析为当前 `min_version`/`max_version` 再校验 `resolved_min <= resolved_max`；`set_client_certificate_mode(None)` 同步置空 `engine_->client_trust` 与 `require_client_cert`；新增 `TlsStreamFdTest.ServerHandshakeConfigPartialProtocolVersionsAndDisableMtls` 回归测试。

---

### #9. `TlsHandshakeCodec` 4 处编码 `uint16_t` 长度静默截断 & ALPN `uint8_t` 截断
位置：`src/tls/handshake/TlsHandshakeCodec.cpp:480-482,1054-1136,1167-1209,1266-1267,1437-1488,1534-1546,1574-1585`

`TlsWriteCursor::ext(type, size_t payload_len)` 直接将 `payload_len` 强转为 `uint16_t` 而未检查 `<= 0xFFFF`，导致以下 4 处编码器在边界输入下产出错误长度前缀：
1. `tls_encode_client_hello`：未检查 `ext_block_len <= 0xFFFF`；PSK 检查 `psk_identity.size() > 0xFFFF - 6` 未计入 binder 区块与头开销；`in.alpn` 条目未校验 `name.empty() || name.size() > 0xFF`（>255 字节会静默截断 `uint8_t`）；未拒绝 `in.has_psk && in.psk_identity.empty()`；
2. `tls_encode_server_hello`：仅校验 `key_share.size() <= 0xFFFF`（应 `<= 0xFFFF - 4`），未校验 `ext_len <= 0xFFFF`；
3. `tls_encode_encrypted_extensions`：允许 65531 B `quic_transport_params` 后叠加 SNI/ALPN/early_data 未校验 `ext_len <= 0xFFFF`；
4. `tls_encode_certificate_request_13`：`2 + 2 * sigalgs.size() <= 0xFFFF` 后加 4 B 扩展头可达 65538，强转 `uint16_t` 截断为 `2`。

**修复方向**：在 `TlsWriteCursor::ext` 增加 `payload_len <= 0xFFFF` 校验，并在上述 4 个编码器的尺寸计算阶段严格验证 `ext_block_len <= 0xFFFF` 及各子字段精确边界。

> ✅ **已修复 2026-12-24**：`TlsWriteCursor::ext()` 校验 `payload_len <= 0xFFFF`；4 个编码器（`tls_encode_client_hello`、`tls_encode_server_hello`、`tls_encode_encrypted_extensions`、`tls_encode_certificate_request_13`）均校验扩展总长 `<= 0xFFFF`、CH 校验非空且 `<= 255` 字节的 ALPN 名、校验非空 `psk_identity` 与含 binder 精确上限、SH 校验 `key_share <= 0xFFFF - 4`；新增 `TlsHandshakeCodecEncodeBounds` 回归测试套件覆盖全部截断边界。

---

### #10. 悬垂借用、空函数指针解引用与错误吞并
位置：
- `src/tls/handshake/Tls13ServerHandshake.h:111` / `src/tls/handshake/Tls13ServerHandshake.cpp:272`
- `src/tls/handshake/Tls12ServerHandshake.cpp:89,174,217,616`
- `src/quic/QuicTlsSession.cpp:1087,1099-1107`

1. **悬垂 `resumed_alpn_`**：`Tls13ServerHandshake::resumed_alpn_`（`std::string_view`）直接借用 `TlsTicketService.cpp:504` 的 `thread_local TlsTicketContents t_staged_resumption`。一旦服务端在 `WaitClientHello2`（HRR）挂起，同线程另一条连接的 ticket 查找会覆写该 thread-local 单元格，令 `resumed_alpn_` 悬垂（目前仅因 `:594` 的 `!after_hrr` 短路碰巧未触发）。
2. **空函数指针解引用**：`Tls12ServerHandshake` 检查 `minter_ != nullptr` 却漏检 `minter_->mint != nullptr`（对比 `Tls13ServerHandshake.cpp:960`）。
3. **畸形 NST 错误被吞**：`QuicTlsSession::handle_new_session_ticket` 解码失败后关闭连接但返回 `void`，`pump_post_handshake()` 不中止循环且返回成功 `{}`。

**修复方向**：将 `resumed_alpn_` 拷贝入独立数组或直接去掉 `thread_local` 中转改由调用方提供栈上 `TlsTicketContents`；`Tls12ServerHandshake` 统一检查 `minter_ != nullptr && minter_->mint != nullptr`；`handle_new_session_ticket` 改为返回 `IoResult<void>` 并在 `pump_post_handshake()` 中短路返回错误。

> ✅ **已修复 2026-12-24**：`Tls13ServerHandshake::resumed_alpn_` 改为自有 `std::array<char, 255>` 拷贝（同步移除死字段 `resumed_age_add_`）；`Tls12ServerHandshake` 补充 `minter_->mint != nullptr` 校验；`QuicTlsSession::handle_new_session_ticket` 返回 `IoResult<void>` 并在 `pump_post_handshake()` 中短路传播 `IoErr::Invalid`；新增 `TlsServerHandshake12Full.NonNullMinterWithNullMintFnIsSafelyIgnored`、`TlsServerHandshake13Psk.ResumedAlpnSurvivesLookupStagingOverwrite` 与 `QuicTlsSessionTest.MalformedShortNewSessionTicketFailsProcessPostHandshake` 回归测试。

---

## 🟠 MEDIUM（性能、内存布局、生命周期与安全卫生）

### #11. 稳态写热路径每 Record 单独分配且越过 16 KiB Size Class
位置：`src/net/detail/TlsStreamFd.cpp:955-996`；`src/tls/connection/TlsConnection.cpp:382-406`

- `TlsStreamFd::seal_write_batch` 批量打包 ~64 KiB 明文（最多可超调至 ~80 KiB / 5 条记录），每组调 `conn_->write(group)`；
- `TlsConnection::emit_sealed` 对每条记录单独 `IoBuf::allocate(kTlsRecordHeaderSize + sealed_len)`：
  - 满 16 KiB 明文记录分配总量 = `5 + 16384 + 17 + 16 (kIoBufControlBlockSize) = 16,422 B`（TLS 1.2 GCM 为 `16,429 B`），**越过 16 KiB size class 仅 38~45 字节**，落入 20 KiB（jemalloc/tcmalloc/mimalloc，~25% 内部碎片）或 32 KiB（幂次分配器，50% 浪费）；
  - 每次 64 KiB 写批产生 **4~5 次 `malloc` + 4~5 个 `IoBufNode` + 4~5 个 `iovec`**；
- 另外 `flush_output()`（`TlsStreamFd.cpp:1066-1086`）在一次短写后因为 `StreamFd` 仍保持 `Ready`，循环会立刻多发一次注定 `EAGAIN` 的 `sendmsg`。

**优化方向**：
1. 在 `TlsConnection` 提供批量 `seal` 接口（或预估批次密文总长一次性分配单个 size-class 对齐 `IoBuf`，如 `64 KiB - 16` 内连续写入多条记录）；若保留单记录分配，可将单记录默认明文上限设为 `16384 - 16 - 5 - 17 = 16346`（1.2 GCM 减 24）以严丝合缝命中 16 KiB slab；
2. 短写后若已写出部分字节且小于本次待写总长，可评估是否直接退出等待可写事件，减少一次无效 `EAGAIN` 系统调用。

> ✅ **已修复 2026-12-24**：
> - `TlsConnection` 新增 `sealed_app_data_size()` 与零分配直写接口 `write_into()`，并重构 `emit_sealed()` 复用共享 `seal_records_into()` 将单次多记录 `write()` 合并进单个 `IoBuf`；
> - `TlsStreamFd::try_write()` 改为通过 `conn_->write_into()` 直接将整批（≤64 KiB 明文，至多 4 条记录）封装入每线程复用的连续 `wire_buf`（`kWriteBatchWireCap = 65652 B`），在非阻塞快路径上通过单次 `stream_fd_.try_write()` 直接写出——**0 次堆分配、0 次 `IoBufNode` 池操作、0 次 `iovec` 组装**；仅在 `WouldBlock` 时按实际未写出尾部长度精确分配 1 块 `IoBuf` 交由自排干机制继续发送；被动 `KeyUpdate` 响应场景仍严格保序于应用数据之前；
> - 注：`flush_output` / `flush_wire_batch` 经核验 `StreamFd::finish_stream_write` 依赖 EPOLLET 下的 `EAGAIN` 才将写状态切为 `Blocked`，故保留循环直至 `WouldBlock` 以维持订阅不变量；
> - 新增回归单测：`TlsConnectionWriteBatch.MultiRecordWritePacksIntoSingleIoBuf`、`TlsConnectionWriteBatch.WriteIntoSealsDirectlyAndOrdersPendingKeyUpdateFirst` 与 `TlsStreamFdTest.TryWriteBatchOrdersKeyUpdateBeforeAppData`。

---

### #12. 同步临时缓冲内嵌在握手引擎中，导致单并发握手占 65~73 KiB
位置：
- `src/tls/handshake/TlsClientHandshakeEngine.h:111,142`（`scratch_[32768]`）
- `src/tls/handshake/TlsServerHandshakeEngine.h:112,135`（`scratch_[32768]`）
- `src/tls/detail/TlsHandshakeContext.h:281`（`open_scratch_[18432]`）

当前单条并发握手内存占用：`TlsClientHandshakeEngine` **~65 KiB**、`TlsServerHandshakeEngine` **~73 KiB**（TCP 嵌在协程帧中、QUIC 堆分配；1 万并发握手即占 **650~730 MB**）。其中占比最大的两块：
- `scratch_`（32 KiB）：仅用于单次同步编码/签名/mint 期间，不跨挂起点（且非 mTLS 客户端发出的最大消息仅 ~101 B）；
- `open_scratch_`（18 KiB）：仅用于 `TlsHandshakeContext` 非连续记录的同步解密暂存（QUIC 与大多数连续 TCP 读根本不用）。

**优化方向**：将 `scratch_`（32 KiB）与 `open_scratch_`（18 KiB）移出每个连接对象，改为 **per-EventLoop / `thread_local` 可复用临时缓冲**（单线程事件循环内非重入同步使用），单此一项即可将每并发握手内存从 **~73 KiB 压降至 ~22 KiB（降幅 ~70%）**，并大幅缩小 TCP 握手协程帧尺寸。

> ✅ **已修复 2026-12-24**：
> - 将 `TlsClientHandshakeEngine` / `TlsServerHandshakeEngine` 内嵌的 `scratch_[32768]`（32 KiB）外移为统一的每线程同步暂存 `tls_handshake_flight_scratch()`，并移除 4 个版本子状态机中的 `Mount::scratch` / `scratch_` 成员；
> - 将 `TlsHandshakeContext` 内嵌的 `open_scratch_[18432]`（18 KiB）改为按需懒分配的 `mem::IoBuf open_scratch_`（40 B 内联，QUIC 及常规连续 TCP 读路径 0 分配；仅在罕见的跨节点记录解密时才从 `thread_local open_tmp` 提升到自有 `IoBuf` 并在 `current_` 结束后立即释放，保证交错调用的上下文完全隔离）；
> - 单并发握手对象体积：`TlsHandshakeContext` ≤ 2 KiB、`TlsClientHandshakeEngine` ≤ 16 KiB（原 ~65 KiB，-75%+）、`TlsServerHandshakeEngine` ≤ 24 KiB（原 ~73 KiB，-68%+）；
> - 新增回归单测：`TlsHandshakeContextRecordMode.EngineFootprintsExcludeTransientScratchBuffers` 与 `InterleavedStraddlingSealedRecordsRemainIsolated`。

---

### #13. 握手状态机与上下文对象组合冗余
位置：
- `src/tls/handshake/Tls13ClientHandshake.h:118-119`、`src/tls/handshake/Tls13ServerHandshake.h:118-119`
- `src/tls/handshake/Tls12ClientHandshake.h:92`、`src/tls/handshake/Tls12ServerHandshake.h:92,103`
- `src/tls/detail/TlsHandshakeContext.h:251-282`
- `src/tls/handshake/TlsClientHandshakeShared.h:116,134-139`、`src/tls/handshake/TlsServerHandshakeShared.h:94`
- `src/tls/handshake/Tls13ServerHandshake.h:99,112`

1. **双份输出 DTO 提前常驻（~3 KiB/握手）**：1.3 客户端与服务端均同时内嵌 `TlsConnectedState state_`（~2.2 KiB，含 2 个空 `EVP_AEAD_CTX` 与一份重复的 `TlsCertificateChain`）和 `TlsQuicHandshakeResult quic_result_`（~820 B），二者互斥且直到 `finish_1_3()` 才填充；1.2 两端也仅为暂存 `alpn` 内嵌了 2.2 KiB 的 `state_`。改为握手中仅保存轻量协商字段，在 `take_state()`/`take_quic_result()` 时就地构造返回，可立即再省 ~2.5~3 KiB；
2. **QUIC 模式冗余 20 KiB TCP 记录层成员**：`TlsHandshakeContext` 在 QUIC 模式下依然内嵌 `open_scratch_` (18 KiB)、`read_cipher_`/`write_cipher_` (1.2 KiB)、`reader_`/`writer_`/`out_`/`current_` 与 5 个 TCP 0-RTT 字段；可通过 `std::variant` 或按模式分离；
3. **滞留大缓冲与死字段**：
   - `TlsHandshakeContext::message_buf_`（最大 100 KiB）在 TCP 模式下返回后从未释放（`quic_step()` `:489` 已释放）；
   - `TlsClientEarlyWindow`（内含 ~600 B `TlsRecordCipher`）无条件嵌在非 0-RTT / 1.2 / QUIC 客户端；
   - `TlsServerHelloState::ch[16384]` / `TlsClientHelloState::ch[8192]` 在首轮 flight 后仅需 `random`(32 B) 和 `sni`(<=255 B)；
   - `Tls12ServerHandshake::ticket_buf_[1024]` 可直接改为局部或复用 `scratch_`；
   - `Tls13ServerHandshake::resumed_age_add_` 为完全未读死成员，`ch_hash_[64]` 仅 `start()` 内局部使用；
   - `hello_.kx` 在 `encap()`/`decap()` 完成后未立即释放。

> ✅ **已修复 2026-12-24**：
> - 4 个版本子状态机（`Tls13ClientHandshake`/`Tls13ServerHandshake`/`Tls12ClientHandshake`/`Tls12ServerHandshake`）全部移除预内嵌的 `TlsConnectedState state_` 与 `TlsQuicHandshakeResult quic_result_`，握手中仅保存轻量的 `alpn_[255]` + `alpn_len_`，在 `take_state()`/`take_quic_result()` 交接点就地构造返回；同时移除 `Tls12ServerHandshake::ticket_buf_[1024]`（改用线程复用 `scratch` 后半段）与 `Tls13ServerHandshake::ch_hash_[64]`（延迟到非 HRR 路径直接 `snapshot13()`）；
> - `TlsHandshakeContext` 将 TCP 记录层状态与 QUIC 回调状态拆入 `std::variant<RecordState, QuicState>`，并在 TCP 模式 `step()` 入口立即释放上一条跨记录消息的 `message_buf_`（避免 100 KiB 证书缓冲钉住至握手结束）；
> - `TlsClientHelloState` 移除 8 KiB 内联 `ch[8192]`，改为 512 B 小对象内联缓冲（SBO）+ 超长精确尺寸 `IoBuf` 并在写入 transcript 后立即释放（常规 CH1 零堆分配，HRR CH2 直接在 `scratch` 中零分配构建发送）；`TlsClientEarlyWindow::write` 改为 `std::unique_ptr<TlsRecordCipher>` 仅在 TCP 0-RTT 场景按需分配并在窗口关闭后立即释放；
> - `TlsServerHelloState` 移除 16 KiB 内联 `ch[16384]` 与 `TlsClientHello view`，首包直接在上下文借用缓冲上零拷贝解码并仅保留 `client_random`/`server_random`/`sni`（HRR 仅按需保存少量回显校验字段并在 CH2 后立即释放）；各子流程在 `encap()`/`decap()`/CKE 编码后立即释放 `kx`（1.3 服务端改为函数局部变量）；
> - 单并发握手对象体积进一步压降：`TlsClientHandshakeEngine` ≤ 5 KiB（`#12` 后 ~14.5 KiB，原 ~65 KiB）、`TlsServerHandshakeEngine` ≤ 6 KiB（`#12` 后 ~23.5 KiB，原 ~73 KiB）；
> - 更新/新增回归单测：`EngineFootprintsExcludeTransientScratchBuffers`、`StraddlingMessageBufferReleasedOnNextStepInRecordMode` 与 `QuicModeDirectConstructionAndRecordNoOps`。

---

### #14. 稳态连接对象内存偏大与读热路径分配问题
位置：`include/fiber/tls/TlsConnection.h:194-212`；`src/tls/connection/TlsConnection.cpp:365`；`include/fiber/net/detail/TlsStreamFd.h:247-273`；`src/net/detail/TlsStreamFd.cpp:229,738,1126-1136`；`include/fiber/quic/QuicTlsSession.h`；`src/quic/QuicTlsSession.cpp:835-839`

1. **每连接内联 511 B `alpn_[256]` + `sni_[255]`**：同时存在于 `TlsConnection`（`TlsStreamFd` 稳态 ~2.46 KiB）与 `QuicTlsSession`（稳态 ~656 B）。典型连接 ALPN 为 `"h2"`/`"h3"`（2 B）、SNI 15~30 B；10 万长连接仅此项占用 ~51 MB。可改为紧凑小缓冲（如内联 32~64 B + 超长溢出，或由 `sni`/`alpn` 共享紧凑存储）；
2. **稳态冗余/遗留成员**：
   - `TlsConnection::message_buf_`（`TlsConnection.cpp:365`）在跨记录 post-handshake 消息派发后**永不释放**（最多钉住 16 KiB 至连接关闭），应改为局部 `IoBuf` 并在派发后自动释放（同时省 40 B 成员空间）；
   - `TlsStreamFd::early_data_`（48 B `IoBufChain`）仅用于服务端 0-RTT，却常驻每条连接并在每次 `try_read()`/`has_pending_read()` 上执行分支；可在 `install_connection` 时直接拼到 `conn_->plaintext_` 前端并彻底移除该成员；
   - `TlsStreamFd::handshake_done_` 与 `conn_.has_value()` 冗余，`shutdown_started_` 与 `conn_->close_sent_` 冗余；
   - `QuicTlsSession::resumption_master_`（49 B 敏感密钥）与 `post_buf_`（48 B）在服务端稳态无任何用途，服务端应在 `finish_handshake` 擦除不存；
   - `QuicTlsSession::finish_handshake()`（`:836-839`）无条件拷贝整块 511 B 数组，应改为按 `alpn_len`/`sni_len` 拷贝；
3. **读热路径预分配与 slab 钉住**：
   - `TlsStreamFd::read_inbound`（`:1126-1136`）在调用 `stream_fd_.try_read` **之前**分配 20~64 KiB `IoBuf`，首次读或满读后的紧接 `try_read` 若遇到 `EAGAIN` 会白做一次大块分配+释放；
   - `deliver_plaintext` 通过 `wire.retain_slice()` 返回切片时，若慢速上层长期仅持有极小切片会钉住整块 20~64 KiB slab（可评估短切片拷贝阈值或由上层流控兜底）。

> ✅ **已修复 2026-12-24**：
> - 在 `include/fiber/tls/TlsInfo.h` 新增单缓存行紧凑元数据存储 `TlsMetadataStorage`（`sizeof == 64 B`，56 B 共享内联 SBO + 超长单次精确堆分配，支持自别名安全更新），替换 `TlsConnection` 与 `QuicTlsSession` 中原本各占 516 B 的 `alpn_[256]` + `sni_[255]`，每连接稳态立省 **~452 B**（`QuicTlsSession` 压至 ≤ 256 B，`TlsConnection` 压至 ≤ 1792 B，`TlsStreamFd` 压至 ≤ 2048 B）；
> - 移除 `TlsConnection::message_buf_`（-40 B，改为 `feed_handshake_fragment` 局部 `IoBuf` 派发后即释放，并将 `reassembly_.consume()` 修正为 `consume_and_compact()` 立即归还已消费节点）；
> - 移除 `TlsStreamFd::early_data_`（-48 B，通过 `TlsConnection::prepend_plaintext()` 在 `install_connection` 直接拼到 `plaintext_` 前端，消除每次 `try_read()`/`has_pending_read()` 分支）及冗余标志 `handshake_done_`/`shutdown_started_`；
> - `QuicTlsSession::finish_handshake()` 改为按实际 `alpn_len`/`sni_len` 拷贝元数据，且服务端立即擦除 `resumption_master` 不再常驻内存；
> - `TlsStreamFd::read_inbound()` 增加每线程 1-slot `spare` 入站 wire `IoBuf` 复用（配合 `inbound_unshared_` 单线程跟踪），避免 `WouldBlock`/EOF/控制帧/短帧反复分配释放 20~64 KiB；`TlsConnection::deliver_plaintext()` 对大块 wire slab（≥ 4 KiB）中的短明文（≤ 256 B）拷贝至紧凑 `IoBuf`，避免慢速上层钉住大 slab 且允许原 wire 缓冲立即回收到 `spare`；
> - 更新/新增回归单测：`TlsConnectionSteadyState.MetadataStorageUsesInlineSboAndSpillsCleanly`、`TlsConnectionSteadyState.FootprintShortPlaintextAndPrependEarlyData`、`TlsStreamFdTest.SteadyStateFootprintExcludesInlineMetadataAndEarlyDataChain`、`QuicTlsSessionTest.SessionFootprintExcludesHandshakeStaging`。

---

### #15. `TlsTranscript12` 对所有 TLS 1.2 握手无条件分配 `>= 16 KiB` 堆缓冲
位置：`src/tls/handshake/TlsTranscript.h:57-89`；`src/tls/handshake/TlsTranscript.cpp:86-130`

`TlsTranscript12::update()` 在首次调用时无条件 `realloc(nullptr, 16384)`，全程拷贝所有握手消息（含完整证书链，最高增至 9 MiB），析构时 `OPENSSL_cleanse` + `free`。但全仓仅在 **TLS 1.2 mTLS `CertificateVerify`** 读取 `buffer()`（`Tls12ClientHandshake.cpp:389` / `Tls12ServerHandshake.cpp:560`）。所有非 mTLS 与会话复用 TLS 1.2 握手都白白承担 16 KiB+ 堆分配、全量拷贝与擦除；即使 mTLS 在 `CertificateVerify` 之后也继续拷贝 `Finished`。

**优化方向**：将 `TlsTranscript12::init(hash, bool keep_buffer)` 改为按需开启原始缓冲（客户端仅当配置了 `client_key`、服务端仅当 `client_trust != nullptr` 且非复用），并新增 `release_buffer()` 在 `CertificateVerify` 完成后立即释放。

> ✅ **已修复 2026-12-24**：
> - 在 `TlsTranscript12` 新增 `init(hash, bool keep_buffer = true)` 与 `release_buffer()`（顺带修复扩容时先擦除旧缓冲及移动源 `inited_`/`keep_buffer_` 清理）；
> - `Tls12ClientHandshake` 仅在配置客户端凭据（`client_chain` + `client_key` 非空）时开启原始缓冲，并在未发送客户端证书或 `CertificateVerify` 签名完成后立即 `release_buffer()`；
> - `Tls12ServerHandshake` 在会话复用（abbreviated）及非 mTLS 完整握手下传 `keep_buffer=false`（全程 0 堆分配），mTLS 场景在空客户端证书或 `CertificateVerify` 验签完成后立即 `release_buffer()`；
> - 新增回归单测：`TlsTranscript12.HashOnlyModeAllocatesNoRawBufferAndMatchesDigest` 与 `TlsTranscript12.ReleaseBufferDropsHeapStorageWhileContinuingHash`。

---

### #16. NIST ECDH 每次握手 6 次多余堆分配 & `TlsKeyExchange` 堆分配/虚调用
位置：`src/tls/crypto/TlsCryptoPrimitives.cpp:191-278`；`include/fiber/tls/crypto/TlsKeyExchange.h`；`src/tls/crypto/TlsKeyExchange.cpp:18-189`

1. **NIST ECDH 6 次多余堆分配**：`tls_ec_generate` 把 `EC_KEY*` 包装进 `EVP_PKEY*`；`tls_ec_public` 用 `EVP_PKEY_get1_EC_KEY` 原子增减引用；`tls_ec_shared` 依次分配 `peer_ec`、`EC_POINT`、`EC_KEY_set_public_key`（内部再克隆 `EC_POINT`）、`peer_pkey`、`EVP_PKEY_CTX`、`EC_PKEY_CTX`，底层最终只调用 `ECDH_compute_key`。改由 `TlsEcKey` 直接存 `EC_KEY*` 并直接调用 `EC_POINT_oct2point` + `ECDH_compute_key` 可省去全部 6 次堆分配/释放；
2. **`TlsKeyExchange` 每次握手 `new/delete`**：仅有 `X25519KeyExchange` (144 B) 与 `EcdhKeyExchange` (120 B) 两个 `final` 实现，却用 `std::unique_ptr<TlsKeyExchange>` 在每次握手（含 HRR/1.2 换组）堆分配并虚调用；改为内联值类型/tagged union（~136 B）可零分配、零虚调用；
3. **`EcdhKeyExchange::encap()` 顺序浪费 CPU**（`TlsKeyExchange.cpp:114-129`）：先生成本端 EC 密钥对，后验证对端点是否在曲线上，面对恶意无效点白做一次 EC 标量乘；
4. **`EcdhKeyExchange::generate()` 部分失败泄漏**（`:96-107`）：`tls_ec_public` 失败未调 `tls_ec_free(key_)`；`tls_ec_shared` 返回单 `bool` 混同了 OOM 与恶意对端点（把本地 OOM 错报为 `BadPeerData`/`illegal_parameter`）。

> ✅ **已修复 2026-12-24**：
> - `TlsEcKey` 直接持有 `EC_KEY*`（不再包装 `EVP_PKEY*`），`tls_ec_public` 直接读取 `EC_KEY`，`tls_ec_shared`/`tls_ec_encap` 直接走 `EC_POINT_oct2point` + `ECDH_compute_key`，省去全部 6 次多余 `EVP_PKEY`/`peer_ec`/`EC_POINT` 克隆/`EVP_PKEY_CTX` 堆分配；
> - `tls_ec_encap` 改为先校验对端点在曲线上再生成本端 `EC_KEY` 密钥对（避免恶意无效点浪费一次 EC 标量乘）；新增 `TlsEcSharedStatus` 明确区分 `BadPeerData` 与本地 OOM `PrimitiveFail`，并修复 `generate()` 在 `tls_ec_public` 失败时的句柄泄漏；
> - `TlsKeyExchange` 改为 136 B 内联可移动值类型（`final`，无虚表/虚调用，`create(group)` 零堆分配返回值），客户端/服务端握手引擎与子状态机全部改为按值持有（X25519 密钥交换全程 0 堆分配）；
> - 更新并新增回归单测：`TlsKeyExchange.InlineValueTypeNoVirtualDispatchAndMoveLifecycle` 及 `TlsKeyExchange.EncapRejectsBadPeerData` 后续复测。

---

### #17. `TlsSignature` 每次 RSA/ECDSA 签名与验签触发 4 次堆分配
位置：`src/tls/crypto/TlsSignature.cpp:283-343`

通过 BoringSSL `EVP_DigestSign`/`EVP_DigestVerify` 签名与验签时：
- `EVP_DigestSignInit` / `EVP_DigestVerifyInit` 堆分配 `EVP_PKEY_CTX` + 内部 `RSA_PKEY_CTX`/`EC_PKEY_CTX`（2 次）；
- `EVP_DigestSignFinal` / `EVP_DigestVerifyFinal` 内部执行 `EVP_MD_CTX_copy_ex` -> `EVP_PKEY_CTX_dup`，再次克隆 `EVP_PKEY_CTX` + 内部 `*_PKEY_CTX`（再 +2 次）后立刻释放；Ed25519 也每次分配/释放 `EVP_PKEY_CTX`。

**优化方向**：在栈上用已有 `TlsHash` 预哈希 `content`，然后直接调用 BoringSSL 底层 `RSA_sign_pss_mgf1`/`RSA_verify_pss_mgf1`/`RSA_sign`/`RSA_verify`/`ECDSA_sign`/`ECDSA_verify`/`ED25519_sign`/`ED25519_verify`，彻底消除 4 次堆分配与 232 B 上下文拷贝；同时顺带消除 `scheme_info()` 二次线性查找。

> ✅ **已修复 2026-12-24**：
> - 在 `src/tls/crypto/TlsSignature.cpp` 移除 `EVP_DigestSignInit`/`EVP_DigestVerifyInit` 与 `EVP_DigestSign`/`EVP_DigestVerify` 路径，改为栈上单次 `SHA256`/`SHA384`/`SHA512` 预哈希 + 直接调用 `RSA_sign_pss_mgf1`/`RSA_verify_pss_mgf1`/`RSA_sign`/`RSA_verify`/`ECDSA_sign`/`ECDSA_verify`/`ED25519_sign`/`ED25519_verify`，彻底消除每次签名/验签的 4 次 `EVP_PKEY_CTX` 堆分配及上下文克隆，并在 Ed25519 签名后立即擦除栈上私钥副本；
> - `scheme_info()` 改为 `switch` 直接分派并由 `sign()`/`tls_verify()` 单次查找后透传至 `pkey_supports()`，消除重复线性扫描；
> - 新增回归单测：`TlsSignatureRoundtrip.DirectPrimitivesHandleEmptyInputsAndUndersizedBuffers`（连同全量 KAT 向量与握手互操作验证通过）。

---

### #18. `Tls12KeySchedule::prf()` 每轮重建 704 B `HMAC_CTX` 且 3 次拷贝 Seed
位置：`src/tls/crypto/Tls12KeySchedule.cpp:36-85`；`src/tls/crypto/TlsCryptoPrimitives.h:50-62`；`src/tls/crypto/TlsCryptoPrimitives.cpp:64-93`

- `prf()` 对 `A(1)`、每轮 `T(i)` 和每轮 `A(i+1)` 都新建并销毁一个 704 B 的 `TlsHmac`（`HMAC_CTX`）。生成 88 B ChaCha20 `key_block`（3 轮）会执行 **6 次 `HMAC_Init_ex`**（多出 12 次 SHA ipad/opad 块压缩与 4.2 KiB `OPENSSL_cleanse`），整次 TLS 1.2 握手多跑 8~10 次 HMAC 密钥初始化；
- 同时把 `seed` 在栈上依次拷贝了 3 遍（`seed` -> `label_seed` -> `block`），并每轮擦除 `block[144]`，未利用 `TlsHmac::update` 的增量接口；
- `TlsHmac::final()` 额外使用 64 B 中转缓冲并擦除，而 BoringSSL `HMAC_Final` 可直接写入 `out`。

**优化方向**：为 `TlsHmac` 增加复用 key 的 `reset()`（`HMAC_Init_ex(&ctx_, nullptr, 0, nullptr, nullptr)`）与 `copy_from()`，对齐 BoringSSL `tls1_P_hash` 在单次 `prf()` 中仅初始化一次密钥调度，并直接增量 `update(a)` + `update(label)` + `update(seed)`。

> ✅ **已修复 2026-12-24**：
> - 为 `TlsHmac` 增加 `reset()`（复用已预计算的 ipad/opad 密钥调度）与 `copy_from()`，修复 `init()` 空 key 与 `reset()` 的歧义、`update()` 空 span 保护，并将 `final()` 改为直接写入 `out` 省去 64 B 中转缓冲拷贝与擦除；
> - `Tls12KeySchedule::prf()` 改为单 `TlsHmac` 全程 `reset()` 复用（单次 `prf()` 仅 1 次 `HMAC_Init_ex`），并支持双段 `seed1`/`seed2` 直接增量 `update()`，彻底移除 `seed[64]`、`label_seed[96]`、`block[144]` 与 `next_a[48]` 的多次栈拷贝与擦除；
> - 新增回归单测：`TlsHmacTest.ResetReusesKeyAndCopyFromForksState`（连同全部 TLS 1.2 PRF 向量与握手互操作验证通过）。

---

### #19. `TlsKeySchedule13` 布局冗余与重复加密开销
位置：`include/fiber/tls/crypto/Tls13KeySchedule.h:81-94`；`src/tls/crypto/Tls13KeySchedule.cpp:82-92,122-136`；`src/tls/crypto/TlsCryptoPrimitives.cpp:54-62`；`src/tls/handshake/Tls13ServerHandshake.cpp:150-170,297-298,504-505`

1. **三阶段密钥同时保存**：`early_secret_`、`handshake_secret_`、`master_secret_` 严格线性递进，合并为单个 `current_secret_`（推进时擦除覆盖）可将 `TlsKeySchedule13` 从 **156 B 缩至 58 B（-63%）** 并即时前向安全擦除过期密钥；
2. **运行时重复计算编译期常量**：
   - `tls_digest_empty` 每次跑完整 `EVP_Digest(nullptr, 0, ...)` 计算 `Hash("")`（每次握手调用 2~3 次），改为 32B/48B `constexpr` 常量表即可零开销；
   - `TlsKeySchedule13` 构造函数每次运行时算 `HKDF-Extract(0, 0)`（PSK 路径随后立即被 `set_psk()` 覆盖白算），同样是编译期常量；
3. **服务端 PSK 多余计算**：`verify_psk_binder()` 和 `start()`/`handle_client_hello2()` 各自构造 `TlsKeySchedule13` 并 `set_psk()`，多做 **3 次 `HKDF-Extract`**；且未开启/未请求 0-RTT 且无 keylog 时仍无条件派生 `client_early_traffic_secret`；
4. **客户端无用开销**：`TlsClientHandshakeShared.cpp:32,39,82` 在 QUIC 模式下仍抽取 32 B 随机 `session_id` 随后丢弃；在 `max_version == 1.2` 时仍无条件生成 X25519 密钥对并发出 `key_share`；0-RTT 时对 `hello.ch` 哈希了两次。

> ✅ **已修复 2026-12-24**：
> - `TlsKeySchedule13` 将 `early_secret_`/`handshake_secret_`/`master_secret_` 合并为单个 `current_secret_`（对象体积从 156 B 降至 58 B，`static_assert(sizeof <= 64)`），并在阶段推进及失败路径即时擦除旧阶段密钥；
> - `tls_empty_hash()`/`tls_digest_empty()` 与 `TlsKeySchedule13` 无 PSK 构造改为 SHA-256/SHA-384 编译期 `constexpr` 常量表，彻底消除运行时 `EVP_Digest(nullptr, 0)` 与无 PSK `HKDF-Extract(0, 0)` 计算，`set_psk({})` 变为 0 开销空操作；
> - `Tls13ServerHandshake` 在 `try_accept_psk()` 中直接初始化并复用连接级 `sched_`（仅做 1 次 `HKDF-Extract`），并将 `resumed_psk_` 替换为仅跨 HRR 保留的 `resumed_binder_key_`（非 HRR 或 CH2 验签后立即擦除）；同时仅在可能接受 0-RTT 或配置 `keylog` 回调时派生 `client_early_traffic_secret`；
> - 客户端 `tls_client_hello_build()` 在 QUIC 模式下跳过 `session_id` 随机数抽取；在 `max_version == 1.2` 时跳过 X25519 密钥生成与 `key_share` 扩展（`Tls12ClientHandshake` 在 SKE 阶段按 `!hello_.kx.valid()` 懒生成）；`tls_client_backfill_psk_binder()` 通过拷贝 `TlsHash` 状态单遍同时产出截断摘要与完整 `Hash(CH1)`，消除 0-RTT 二次哈希；
> - 更新并新增回归单测：`TlsHash.ChunkedMatchesOneShotAndReference`、`TlsKeySchedule13.EmptyPskEqualsNoPsk`（含 SHA-384 与 `sizeof <= 64` 校验）、`TlsClientHandshakeBounds.ClientHelloBuildSkipsUnusedWorkAndSinglePassEarlyHash`。

---

### #20. 握手 Flight 未合帧 & QUIC 握手分配/双解析
位置：`src/tls/detail/TlsHandshakeContext.cpp:369-379,555-607`；`src/quic/QuicTlsSession.cpp:642-666,682,947`

1. **TCP 握手明文发包双倍分配**：`TlsHandshakeContext::emit()` 明文路径先 `IoBuf::allocate` 拷贝消息，再交给 `TlsRecordWriter::write` 单独分配 5 B header（每次发消息 2 次分配 + 2 个节点；连 6 B CCS 也要 2 次分配；TLS 1.2 服务端 flight 产生 8~10 次分配）。直接单次分配 `kTlsRecordHeaderSize + chunk` 并合并同一 flight 消息可显著减少分配与记录头开销；
2. **TCP 1.3 加密 flight 未合帧**：`Tls13ServerHandshake::send_server_flight` 将 `EE`、`[CR]`、`Cert`、`CV`、`Fin` 分别做 4~5 次独立 AEAD seal 与独立 record，可合入同一条 Handshake record；
3. **TCP 0-RTT 交付多余拷贝**：`TlsHandshakeContext.cpp:369-379` 当 `result.in_chain == true` 时已就地解密，仍分配新 `IoBuf` 并 `memcpy` 到 `early_sink_`；
4. **QUIC 出站 CRYPTO 未合并**：`QuicTlsSession::on_quic_add_data` 对每条握手消息单独申请 `QuicOutputFrame` + `IoBuf::allocate` + `memcpy`（服务端单次 flight 6 次分配拷贝），同加密级别连续消息可合并追加；
5. **QUIC 服务端 transport params 双次解析**：开启兼容版本协商时，`maybe_compatible_version_transition`（`:682`）和 `apply_peer_transport_params`（`:947`）对同一份参数解析了两遍。

> ✅ **已修复 2026-12-24**：
> - `TlsHandshakeContext::emit()` 明文路径与 `send_ccs()` 改为单次分配 `kTlsRecordHeaderSize + chunk` 连续 `IoBuf` 直接写入记录头与负载（去除 2 次分配 / 2 节点拆分及 `RecordState::writer` 成员）；
> - 新增 `TlsHandshakeFlightBuffer` 合帧缓冲，将 `Tls13ServerHandshake`（`EE+[CR]+Cert+CV+Fin`）、`Tls13ClientHandshake`（`[Cert+[CV]]+Fin`）、`Tls12ServerHandshake`（`SH+Cert+SKE+[CR]+SHD` 及 `SH+[NST]`）、`Tls12ClientHandshake`（`[Cert]+CKE+[CV]`）同级别连续握手消息合为单条记录（单次 AEAD seal / 单次分配 / 单次 QUIC `add_handshake_data`）；
> - `TlsHandshakeContext::open_current()` 在 0-RTT 接受且 `result.in_chain == true` 时改为零拷贝 `early_sink->append_chain(std::move(rec.current.payload))` 直接拼接已就地解密裁切好的链；
> - `QuicTlsSession::on_quic_add_data()` 在同加密级别尾帧为连续未发送 `CRYPTO` 帧时自动合并追加（避免额外 `QuicOutputFrame` 与 CRYPTO 帧头开销）；
> - `QuicTlsSession::HandshakeBase` 移除 1024 B 原始 `peer_transport_params` 拷贝缓冲，改为在 `on_quic_peer_params()` 按正确对端角色单次解析为 `QuicTransportParams`（顺带修复 `maybe_compatible_version_transition` 误传 `QuicTransportParamOwner::Server` 的缺陷），供兼容版本协商与 `apply_peer_transport_params()` 复用；
> - 新增回归单测：`TlsHandshakeContextRecordMode.PlaintextEmitAndCcsUseSingleNodeAndZeroCopyEarlySink`、`TlsServerHandshakeBounds.ServerFlightsCoalesceIntoMinimalRecords`、`QuicTlsSessionTest.ServerHandshakeFlightCoalescesIntoSingleCryptoFrame`（连同 `QuicClientTest` 版本协商等全量回归验证通过）。

---

### #21. `noexcept` 异常逃逸、未检查 OOM 与多处 UB
位置：
- `src/tls/crypto/TlsSignature.cpp:173,263`；`src/tls/crypto/TlsCertificate.cpp:104-147,307,412,498,562`
- `src/tls/handshake/TlsTranscript.cpp:50-71,111-128`
- `src/tls/crypto/TlsSecret.cpp:31-37`
- `include/fiber/net/TlsParams.h:91-110`

1. **`noexcept` 函数内调抛异常 STL**：`TlsPrivateKey::parse_pem`、`TlsCertificate::parse_pem_bundle`、`TlsTrustStore::from_pem_bundle` 标了 `noexcept`，但内部调用非 `noexcept` 的 `std::string`/`std::vector` 解析器（且加载系统 CA bundle 时同时在堆上保留 ~150+ 证书的 ~300+ 个 `std::string`），OOM 时直接 `std::terminate()`。应改为复用单块可控缓冲流式解析；
2. **`sk_X509_push` 未检查返回值**（`TlsCertificate.cpp:562`）：OOM 时静默丢弃中间证书变成 `UnknownCa`；且无中间证书时（`chain.size() == 1`）仍无条件分配/释放空 `STACK_OF(X509)`；
3. **`TlsTranscript12` 多处边界缺陷**：`buf_len_ + message.size()` 先加后检整数溢出；空 span `{nullptr, 0}` 触发 `memcpy(nullptr, nullptr, 0)` UB；`reserve()` 失败时 `hash_` 已推进失步；`realloc` 迁移旧内存前未擦除；移动源未清除 `inited_`；重调 `init()` 未清零 `buf_len_`；
4. **`TlsSecret::from_bytes` 空 span UB**（`TlsSecret.cpp:35`）：未判 `!src.empty()` 直接 `memcpy(..., src.data(), 0)`；
5. **`TlsAlpnList` 伪 `noexcept` 移动**（`TlsParams.h:91-110`）：移动构造/赋值标 `noexcept` 并 `NOLINT` 抑制告警，却调用会分配内存的 `rebind_views()`；直接 `std::move(other.views_)` 即可真正 O(1) 零分配。

> ✅ **已修复 2026-12-24**：新增内部 `src/tls/crypto/TlsPem.{h,cpp}`（`tls_pem_find` 以 `string_view` 原位匹配 BEGIN/END 标记；`TlsPemScratch` 内置 4 KiB 栈 SBO 并在增长/析构前 `tls_secure_wipe`；`tls_pem_decode` 先校验 `b64_len % 4 == 0` 与 `max_der_len` 上限后以 256 B 栈分块流式解码直写 `scratch`，不再堆拷贝 base64 明文，常规密钥/证书 0 堆分配；新增 nothrow `tls_pem_read_file` 统一收口 `TlsCertificate`/`TlsCredential`/`TrustStore` 文件加载并移除 `src/net` 两处 `bugprone-exception-escape` 抑制与 `Content` 拷贝），`TlsPrivateKey::parse_pem`、`TlsCertificateChain::parse_pem_bundle`、`TlsTrustStore::from_pem_bundle`、`TlsCredential::create` 与 `TrustStore::create` 均流式/无异常分配解析；`tls_verify_chain` 仅在存在中间证书时分配 `STACK_OF(X509)`，`sk_X509_push` 失败返回 `NoMem`；`TlsTranscript12::update_message` 改为先验整条消息总长与 `reserve` 保持原子性并补充 hash 失败毒化，`TlsTranscript13` 同步在 `init`/`update`/`restart_message_hash` 失败路径毒化并跳过空 span；`TlsSecret::from_bytes` 空 span 跳过 `memcpy`；`TlsAlpnList` 移动改为直接转移 `owned_`/`views_`，真正 O(1) 零分配并移除 `NOLINT`。新增 `tests/TlsAudit21Test.cpp`（`TlsPem.*`、`TlsVerifyChainLeafOnly.*`、`TlsSecretEdges.*`、`TlsTranscriptEdges.*`、`TlsAlpnListMove.*`）。

---

### #22. 敏感密钥材料未擦除 / 滞留生命周期过长
位置：
- `src/tls/crypto/TlsSignature.cpp:173-214,263-269` & `src/net/TlsCredential.cpp:105`（PEM 解码后的明文私钥 `std::string` 释放前未 `OPENSSL_cleanse`）
- `include/fiber/tls/crypto/TlsKeyExchange.h:45-51`（`TlsKxShared` 无 `wipe()`，全部 5 处握手调用方均以 `const TlsKxShared z` 接收从未擦除）
- `include/fiber/tls/crypto/TlsSecret.h:56-61` & `include/fiber/tls/crypto/Tls12KeySchedule.h:46-49`（`TlsTrafficKeys`/`Tls12WriteKeys` 无 `wipe()`，`TlsConnection.cpp:101-153` KeyUpdate 与各错误路径未擦除）
- `src/tls/connection/TlsConnection.cpp:43-59`（构造时只 move app secrets，未擦除传入右值 `TlsConnectedState` 里的 `resumption_master` 与 `tls12_master`）
- `src/tls/crypto/Tls13KeySchedule.cpp:195,229,268`（派生一半失败时未擦除已派生的另一半）
- `src/tls/handshake/TlsClientHandshakeEngine.cpp:345` & `Tls13ClientHandshake.cpp:124,656`（回退 TLS 1.2 / 0-RTT 被拒 / EOED 后未清除 `sched_` 与 `early_.write`）
- `src/tls/session/TlsTicketService.cpp:452-490`（`open()` 中途解析失败提前 return 未擦除栈上已解密 `plain`/`secret`）
- `src/http/endpoint/Http1Endpoint.cpp:11` / `Http2Endpoint.cpp:12` / `TcpEndpointBase.cpp:48`（服务端启动后长期保留两份明文 `ticket_keys`）

> ✅ **已修复 2026-12-24**：
> - PEM 私钥解码明文与文件缓冲已由 `#21` 的 `TlsPemScratch` / `tls_pem_read_file` 统一擦除；
> - 为 `TlsKxShared`、`TlsTrafficKeys`、`Tls12WriteKeys` 新增 `wipe()` 方法；全部 5 处握手密钥交换调用点（1.3 客户端/服务端含 HRR、1.2 客户端/服务端，并移除 `Tls12ServerHandshake::z12_` 冗余成员）在派生后与所有错误路径立即擦除共享密钥，`Tls12*` 同步在拷贝后立即擦除栈上 `Tls12WriteKeys` 临时副本；
> - `Tls13KeySchedule` 的 `tls13_traffic_keys` 补充部分派生失败时 `keys.wipe()`；`TlsRecordCipher` 析构与移动源同步 `OPENSSL_cleanse` 清理 `iv_` 与 `aead_ctx_`；
> - `TlsConnection` 构造时显式擦除移入 `TlsConnectedState` 中未使用的 `resumption_master` 与 `tls12_master`，新增析构函数擦除 `own_secret_`/`peer_secret_`，`handle_key_update()` 与 `send_pending_rekey()` 在所有成功及错误路径擦除 `keys` 与未提交的 `next`；
> - 握手阶段缩短密钥滞留：`TlsClientHandshakeEngine` 回退 TLS 1.2 时立即 `sched_.reset()` 并擦除构造期 `early_secret`；`tls_client_backfill_psk_binder` 擦除 `binder_key`；`swap_cipher`/`tls_client_init_early_write` 在 `fresh.init` 失败时亦擦除 `keys`；1.3 两端握手完成及 0-RTT 被拒/EOED 后立即擦除 `client_hs_`/`server_hs_`/`client_early_`/`sched_`；
> - `TlsTicketService::mint_thunk()` 与 `open()` 通过作用域擦除守卫确保所有提前返回、解析失败及过期路径均擦除 `master`/`secret`/`plain`/`payload.buf`，`lookup_thunk()` 未命中时清理 staging 密钥；
> - `Http1Endpoint`/`Http2Endpoint` 改为将 `options.tls` 移入 `TcpEndpointBase` 并通过 `tls()` 构造参数（消除第二份 `ticket_keys`），`TcpEndpointBase` 在 `build_ticket_service()` 擦除栈上解码后的 16 B 密钥并在服务构建后与析构时擦除并释放 `tls_.ticket_keys`；
> - 新增回归单测 `tests/TlsAudit22Test.cpp`（`TlsKeyHygiene.*`）。

---

## 🟡 LOW（协议边界打磨、结构体微优化与代码卫生）

### #23. 协议边界、RFC 合规与跨层契约一致性
1. **ALPN 0 长度协议名 & `memcmp` UB**：`TlsExtensionCodec.cpp:26-40`（`TlsAlpnCursor::next`）与 `TlsHandshakeCodec.cpp:100-121` 允许空 ALPN 协议名，导致 `TlsHandshakeMessage.h:87` 对空 `string_view` 调用 `memcmp(cur+1, nullptr, 0)`（UBSan 违规）；
2. **其他解码 RFC 校验补齐**：
   - `parse_server_name`（`TlsHandshakeCodec.cpp:36-62`）未拒空列表、空 `HostName` 和重复 `host_name`；
   - `parse_pre_shared_key`（`:125-179`）未拒 0 identity / 0 binder、空 identity 和 `< 32 B` binder；
   - `parse_key_share_entries`（`:78-98`）未拒重复 named group；
   - `parse_server_key_share`（`:529-550`）接受 4 字节 0 长度 `key_share`，与 2 字节 HRR 混淆；
   - `parse_client_hello_extensions`（`:306-308`）未校验 `renegotiation_info` 格式（且 `Tls12ServerHandshake` 无条件回显 RI）；
   - `parse_certificate_list`（`:656-660`）对 TLS 1.3 per-entry extensions 直接跳过未校验结构（与头文件注释不符）；
3. **状态机边界**：
   - `TlsClientHandshakeEngine.cpp:69-75` / `TlsServerHandshakeEngine.cpp:71-79`：在 fork 前收到 CCS 被静默忽略而非 `UnexpectedMessage`；
   - `TlsServerHandshakeEngine.cpp:274-305`：QUIC `on_peer_transport_params` 在 `null_compression`/`allow13` 校验之前触发；
   - `TlsHandshakeContext` / 1.3 引擎切换密钥前未校验当前 record 无尾随字节（RFC 8446 §5.1）；
   - `TlsClientHandshakeEngine.cpp:233`：`early_.written + data.size() > session_->max_early_data` 存在加法溢出风险；
   - `TlsRecordCipher` `++seq_` 未做 `UINT64_MAX` 回绕防护；
   - `Tls13ClientHandshake.cpp:544-608,667`：`send_client_certificate_13` 把 OOM/编码错误统一映射为 `HandshakeFailure` 而非 `InternalError`；
4. **QUIC 票据服务默认回退违背契约**：`QuicTlsSession.cpp:275-288,470-471` 在 `ticket_service == nullptr` 时静默回退到进程级 10 年永不轮换的 `default_ticket_service()`，与 `TlsParams.h:168-174` 文档及 `TlsStreamFd` 行为矛盾，且导致 `Http3Endpoint` 无法配置轮换票据密钥。

> ✅ **已修复 2026-12-24（#23.1–#23.3；#23.4 票据密钥功能按需求暂保持不变）**：
> - `TlsAlpnCursor::next()` 拒绝 0 长度协议名，`parse_alpn_list()` 拒绝空列表，`TlsAlpnProtocolsView::contains()` 守卫空 `protocol` 与 0 长度条目消除空指针 `memcmp` UB；
> - `parse_server_name()` 拒绝空列表、空 `host_name` 与重复 `host_name`；`parse_pre_shared_key()` 拒绝 0 identity / 0 binder、空 identity 与 `< 32 B` binder；`parse_key_share_entries()` 拒绝重复 `named_group`；`parse_server_key_share()` 拒绝 4 B 0 长度 `key_share`；`parse_client_hello_extensions()` 校验 `renegotiation_info` 格式并在 `Tls12ServerHandshake` 拒绝非空初始 RI、仅在客户端携带空 RI 或 `0x00FF` SCSV 时回显；`parse_certificate_list()` 对 TLS 1.3 per-entry extensions 执行 TLV 结构与去重校验；
> - `TlsClientHandshakeEngine`/`TlsServerHandshakeEngine` 拒绝 fork 前 CCS（`UnexpectedMessage`）；`TlsServerHandshakeEngine` 将 QUIC `on_peer_transport_params` 移至版本/压缩/session_id 校验之后；`TlsHandshakeContext` 新增 `has_unconsumed_record_bytes()` 并在 1.3 密钥切换点、1.2 CCS 与 `TlsConnection` `KeyUpdate` 强制执行 RFC 8446 §5.1 记录对齐校验；`TlsClientHandshakeEngine::write_early_data` 改为无溢出减法比较；`TlsRecordCipher` 新增 `Status::SeqExhausted` 防止 `seq_` 在 `UINT64_MAX` 回绕；`Tls13ClientHandshake::send_client_certificate_13` 精确区分 `HandshakeFailure`（无共同签名算法）与 `InternalError`（编码/OOM/签名失败）；
> - 新增回归单测 `tests/TlsAudit23Test.cpp`（`TlsAudit23Codec.*`、`TlsAudit23Fsm.*`、`TlsAudit23Record.*`）。

---

### #24. 结构体填充、微优化、死代码与代码卫生
1. **删除死文件**：`include/fiber/net/detail/TlsSessionOps.h`（BoringSSL 时代遗留 `SSL_SESSION` 声明，全仓零引用）；
2. **修复显式析构移动赋值 UB**：`TlsRecordCipher.cpp:121-127`、`TlsCertificate.cpp:200-211,355-362` 在 `operator=` 中调用 `this->~T()` 后直接写成员（`[basic.life]` UB），应抽 `cleanup()` 函数释放句柄；
3. **压缩高频结构体对齐填充与冗余成员**：
   - `TlsClientHello`（`TlsHandshakeMessage.h:106-179`）：重排成员去 73 B 填充（360 B -> 288 B），清理全仓未读的 `signature_algorithms_cert`/`record_size_limit`/`encrypt_then_mac`/`psk_binder_count`；
   - `TlsServerHello`（160 B -> 136 B）、`TlsEncryptedExtensions`/`TlsServerKeyExchange`（48 B -> 40 B）、`TlsCertificateRequest13`（移除恒真 `has_signature_algorithms`，56 B -> 48 B）、`TlsServerParam`（88 B -> 72 B）；
   - `TlsCertificate`（`TlsCertificate.h:96-98`）：移除与 `CRYPTO_BUFFER_len` 重复的 `der_len_`，使 `TlsCertificate` 24 B -> 16 B、`TlsCertificateChain` **248 B -> 168 B（-80 B）**；
   - `TlsReadCursor`（`TlsCursor.h:18-24`）：删除全仓无引用的 `begin_` 成员（24 B -> 16 B），并补齐缺失的 `#include <span>`、移除无用 `<cstring>`；
   - `TlsTranscript13` / `TlsTranscript12`：直接复用内部 `TlsHash` 的 `algo_`/`inited_` 省去重复字段与填充；
4. **局部 CPU / 代码质量微优化**：
   - `TlsSuitePreference.cpp:9-13`：用 `inline constexpr` 预计算 ChaCha 优先表消除函数内 `static` `__cxa_guard` 原子读和运行时 324 次循环；同时把 `#include <openssl/aead.h>` 收口回 `TlsCryptoPrimitives`；
   - `TlsClientStaging.cpp:19,36`：避免对同一 `param.server_name` 调用两次 `IpAddress::parse`；
   - `TlsCredential.cpp:17-22,106-109`：`Content` 路径避免整份 PEM 堆拷贝，保留 `IoErr::NotFound` 错误码；
   - `TlsServerHandshakeShared.cpp:25-77`：先过滤版本/认证类型再扫描客户端套件列表（减少 ~3× 扫描）；复用 `TlsAlpnProtocolsView::contains`；
   - `TlsHandshakeCodec.cpp`：消除 `in.alpn` 三次遍历，合并重复的 `extension_seen`/`ext_seen`，为 `TlsClientHello`/`TlsEncryptedExtensions` 解码直接提取 `quic_transport_params` 避免调用方重复扫描 `extensions_block`；
   - `TlsTcpStream.cpp`：将 22 个单行热路径透传接口移回头文件 `inline`；
   - `Tls12ServerHandshake.cpp`：合并 `send_abbreviated_flight_12` 与 `send_final_flight_12` 之间 45 行重复代码；
   - `Tls13ClientHandshake.cpp`：提取重复的 `session_id_echo_ok`；
   - `TlsServerHandshakeEngine.h:48` / `Tls13ServerHandshake.h:35` / `TlsKeyExchange.h:53`：补全漏写的 `public` 继承修饰符（`public common::NonMovable`）；
   - `TlsSecret.h:14,18,48`：移除无用 `#include IoError.h` 与过时 `friend class TlsKeySchedule13`；
   - `TlsCipherSuites.h:30`：移除或标注未实现的 `TlsNamedGroup::Ffdhe2048`；
   - `TlsCryptoPrimitives.cpp:158-174`：移除 `tls_x25519_shared` 中多余的全零检查（BoringSSL 已内置），并在 `TlsHash::final()` 中清除 `inited_ = false`。

> ✅ **已修复 2026-12-24**：
> - 删除全仓零引用的死文件 `include/fiber/net/detail/TlsSessionOps.h`；
> - `TlsRecordCipher`、`TlsCertificate`、`TlsTrustStore` 抽出私有 `cleanup()`，消除移动赋值中的 `this->~T()` UB；
> - 重排结构体成员并清理冗余字段：`TlsClientHello`（360 B -> 304 B，移除未读的 `signature_algorithms_cert`/`record_size_limit`/`encrypt_then_mac`/`psk_binder_count` 并保留解码语法校验，新增直接提取的 `quic_transport_params`）、`TlsServerHello`（160 B -> 136 B）、`TlsEncryptedExtensions`（重排并直接提取 `quic_transport_params`，56 B）、`TlsCertificateRequest13`（移除恒真 `has_signature_algorithms`，56 B -> 48 B）、`TlsServerKeyExchange`（48 B -> 40 B）、`TlsServerParam`（保持 `int` 公开 ABI，88 B -> 80 B）、`TlsCertificate`（移除 `der_len_` 改用 `CRYPTO_BUFFER_len`，24 B -> 16 B；`TlsCertificateChain` 248 B -> 168 B）、`TlsReadCursor`（移除未用 `begin_` 并补全 `<span>`/移除 `<cstring>`，24 B -> 16 B）、`TlsTranscript13`/`TlsTranscript12` 复用 `TlsHash::algorithm()`/`initialized()`；
> - 局部微优化与代码卫生：`TlsSuitePreference` 预计算 `inline constexpr kTlsSuitePreferenceChaChaFirst` 并把 `tls_has_aes_hardware()` 收口回 `TlsCryptoPrimitives`（消除 `__cxa_guard` 与 `TlsSuitePreference.cpp` 的 `<openssl/aead.h>` 依赖）；`TlsClientStaging` 复用 `server_ip` 避免重复 `IpAddress::parse`；`TlsCredential` `Content` 零拷贝已在 `#21` 完成（`File` 缺失仍保持单测契约 `IoErr::Invalid`）；`TlsServerHandshakeShared` 套件选择先过滤版本/认证类型再扫客户端列表，并复用 `TlsAlpnProtocolsView::contains`；`TlsHandshakeCodec` 合并 `extension_seen`/`ext_seen`、消除 `in.alpn` 三次遍历并在 CH/EE 解码中直接提取 `quic_transport_params`（调用方不再重扫 `extensions_block`）；`TlsTcpStream` 22 个单行透传方法内联至头文件；`Tls12ServerHandshake` 合并 `send_nst_ccs_finished_12` 消除重复代码；`Tls13ClientHandshake` 提取 `session_id_echo_ok`；补全 `TlsConnection`/`TlsServerHandshakeEngine`/`Tls13ServerHandshake` 的 `public common::NonMovable`；清理 `TlsSecret.h` 冗余 `#include` 与过时 `friend`；标注 `TlsNamedGroup::Ffdhe2048` 为未实现；移除 `tls_x25519_shared` 冗余全零比较并在 `TlsHash::final()`/`update()` 失败时清除 `inited_`；
> - 新增回归单测 `tests/TlsAudit24Test.cpp`。
