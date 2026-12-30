# ShadowQUIC 协议与魔改增强说明文档

本文档完整记录当前仓库中 **ShadowQUIC** 的基础转发协议规范，以及针对主动探测防御、QUIC/TLS 浏览器指纹拟态（Chrome Parrot）、服务端回包特征对齐、连接生命周期管理与高并发吞吐所做的全部底层改造细节，便于日后查阅、维护或迁移部署。

---

## 一、整体架构与核心组件

本项目由三层核心模块协同工作，从最底层的密码学握手一直覆盖到上层的代理会话调度：

| 模块目录 | 职责定位 | 关键改造点 |
| --- | --- | --- |
| `rustls-jls/` | TLS 1.3 与 JLS（伪随机数鉴权 + SNI 伪装转发）密码学栈 | 后量子混合密钥交换 `X25519MLKEM768`、Chrome 155 TLS 扩展拟态（ML-DSA 签名算法、`trust_anchors 0xca34`、GREASE ECH / ALPS / Brotli / 扩展乱序）、双代滑动窗口 `ClientHello.random` 防重放过滤器、`Tls13ClientSessionValue` 持久化序列化（`to_persist_bytes` / `from_persist_bytes`） |
| `quinn-proto-jls/` | QUIC 协议状态机与报文封装引擎 | Chrome `Initial` 报文特征（`1250` 字节对齐、起始包号 `1`、`QuicChaosProtector` 帧切片乱序）、服务端紧凑粘连回包（取消 `Server Initial` 零填充并与 `Handshake` 同包粘连）、早期流长度随机抖动、1-RTT GF(256) Cauchy 滑动窗口 FEC（`0x3ec0`/`0x3ec1`/`0x3ec2`）+ 多级交织编码（FEC v2 stride-2、FEC v3 stride 2/3/4 + 窗口 32）+ `FEC_TELEMETRY`（`0x3ec3`）与 `FEC_V3_ANNOUNCE`（`0x3ec4`）双向同步/能力宣告 + 交互相优先调度、HARQ 反馈与 BBR 误降速抑制、交付率限速器退让（Policer Backoff）、填充后延迟 `FEC_SRC` 编码与 `MIN_PACKET_SPACE` 小包 GSO 保护 |
| `shadowquic/` | 代理协议编解码、连接池调度与入站/出站实现 | `H3SettingsPreface` 控制帧拟态、`EnableFec`（`0x02`）能力协商、`upstream_mimic` 证书链 Brotli 长度 / SCID / 传输参数校准、AES-256-GCM 持久化 0-RTT `session-cache` + 5s 握手超时兜底、按需建连与 30 秒空闲自动断开归零、平滑五元组轮换与优雅排空、512 深度 UDP 突发队列、REST `/api/v1/fec_stats` / `/api/v1/fec_history` / `/api/v1/health` 与 `/fec` 仪表盘 |

---

## 二、基础 ShadowQUIC 协议规范（应用层报文格式）

ShadowQUIC 运行在已完成 JLS 鉴权的 QUIC 连接之上，连接内不再重复发送明文账号密码（`SunnyQUIC` 除外）。所有代理由客户端主动打开流或数据报发起，整数与浮点数均采用**网络字节序（Big-Endian）**。

### 1. 命令头（双向流 Bistream 发起）

每条代理由客户端打开一条 QUIC 双向流（Bidirectional Stream），首字节为 `CMD`：

| `CMD` | 名称 | 格式 | 说明 |
| --- | --- | --- | --- |
| `0x01` | `TCP Connect` | `CMD(1B) \| SOCKSADDR` | 建立到目标地址的 TCP 转发，后续双向字节流直接透传负载 |
| `0x03` | `UDP Over Datagram` | `CMD(1B) \| SOCKSADDR` | 建立 UDP 关联（控制流），UDP 载荷走 QUIC Unreliable Datagram（`over-stream: false`） |
| `0x04` | `UDP Over Stream` | `CMD(1B) \| SOCKSADDR` | 建立 UDP 关联（控制流），UDP 载荷走 QUIC 单向流 Unistream（`over-stream: true`） |
| `0x05` | `SunnyQUIC Auth` | `CMD(1B) \| AUTH_HASH(64B)` | 仅用于 `SunnyQUIC` 模式，ShadowQUIC 不使用 |
| `0xFF` | `SQExtension` | `CMD(1B) \| OPCODE(8B) \| ...` | 协议扩展子命令（连接状态查询、HTTP/3 序言交换、在线用户管理） |

其中 `SOCKSADDR` 采用标准 SOCKS5 地址编码：`ATYP(1B: 0x01=IPv4, 0x03=域名, 0x04=IPv6) | ADDR(变长) | PORT(2B)`。

### 2. UDP 转发与 `CONTEXT ID` 映射机制

为尽可能压低外层封装头开销、把最大可用 MTU 留给内层应用（如 HTTP/3 视频流、游戏包），UDP 代理将**控制面**与**数据面**分离：

1. **控制流（双向流 Bistream）**：保持长开，仅用于在首次见到某个目标地址时传递 `SOCKSADDR + CONTEXT ID(2B)` 映射关系；控制流一旦关闭，整个 UDP 会话立即终止回收。
2. **双独立 ID 空间**：客户端→服务端、服务端→客户端各自独立维护一套 2 字节 `CONTEXT ID` 编号空间，并在同一条控制流上注册。
3. **数据面封装**：
   - **Datagram 模式（`over-stream: false`，推荐默认）**：每个 QUIC Datagram 仅前置 `2` 字节 `CONTEXT ID`，紧跟原始 UDP 载荷（`CONTEXT ID(2B) | PAYLOAD`），无长度字段，无队头阻塞。
   - **Stream 模式（`over-stream: true`）**：每个 `CONTEXT ID` 打开一条 QUIC 单向流，流首写一次 `CONTEXT ID(2B)`，后续循环写入 `LEN(2B) | PAYLOAD`。

### 3. 扩展子命令（`CMD = 0xFF`）

8 字节 `OPCODE` 分为两类：

- **`OPCODE = 0x01`（连接级扩展 `ExtOpcodeConn`）**
  - `0x00`（`GetConnStats`）：查询对端 QUIC 丢包数、发包数、RTT 与当前路径 MTU。
  - `0x01`（`H3SettingsPreface`，**本次魔改新增**）：连接建立初期在首条双向流上交换仿真 HTTP/3 `SETTINGS` 与 QPACK 控制流序言帧（客户端发送 `23` 字节 Chrome 特征 `SETTINGS`，服务端回复 `20` 字节标准 H3 `SETTINGS`），使连接刚建立时的早期 1-RTT 帧长度和收发时序贴合真实浏览器打开网页时的 HTTP/3 控制流行为。
  - `0x02`（`EnableFec(u8)`，**本次魔改新增**）：协商 1-RTT GF(256) FEC + HARQ 能力（载荷为协议版本号：`4` 在 v3 基础上支持 `FEC_DELIVERY` 接收统计，`3` 支持多级交织 stride 2/3/4、窗口 32 与 `FEC_V3_ANNOUNCE`，`2` 支持突发交织修包与双向 `FEC_TELEMETRY`，`1` 为基础版兼容）。客户端优先发送 `4`，服务端按能力回复 `4/3/2/1`；若对端只支持 `2` 则自动使用 v2 上限（窗口 24、stride 2）；若对端返回 `NotAvailable` 则回退 v1；若对端未开启 `fec.enabled: true` 或为原版 ShadowQUIC 节点，会自动优雅降级关闭 FEC。
  - `0x03`（`DiagEcho(Vec<u8>)`，**本次魔改新增**）：有界回显诊断扩展，仅由 `shadowquic diag` 使用（单请求上限 64 KiB），用于在真实隧道内测量路径丢包、RTT 和 MTU。
  - `0x04`（`SetDownloadBandwidth(u64)`）：为当前连接设置下行 BBR 软封顶，单位为 bit/s。
  - `0x05`（`JoinDownloadBudget`）：以 `u128` 组 ID 和 `u64` bit/s 加入共享下行预算。服务端按已认证账号查找组，同组各连接须协商相同速率。
  - `0x06`（`SpeedTest`）请求指定方向和时长的流式测速，由接收方统计有效字节数。`0x07` 查询发送端丢包计数和限速等待时间，`0x08` 承载原版回显探针。`0x09` 先回显探针，再返回 VPS 从解码请求到准备回复及首次生成回复 QUIC 包的耗时。
- **`OPCODE = 0x02`（用户管理扩展 `ExtOpcodeUser`）**：支持在线增删用户与流量统计（仅 `admin` 前缀认证用户可调用）。

---

## 三、核心魔改特性详解

### 1. 客户端 Chrome QUIC + TLS 指纹完全拟态（`chrome-parrot: true`）

原生 `quinn` + `rustls` 在明文/半明文握手阶段具有非常明显的工具库特征（如 `1200` 字节包长、8 字节源连接 ID、单包顺序 `CRYPTO` 帧、缺少后量子密钥共享与浏览器专有扩展）。开启 `chrome-parrot: true` 后，客户端从 UDP 首包到 1-RTT 早期的全链路特征均对齐现代桌面版 Google Chrome：

#### （1）QUIC 传输层与首包特征
- **连接 ID（CID）长度对齐**：客户端源连接 ID（`SCID`）固定为 **`0` 字节**，初始目的连接 ID（`DCID`）固定为 **`8` 字节随机值**（与 Chrome 访问公网 HTTP/3 站点完全一致）。
- **`Initial` 包长与包号编码**：
  - 首轮 `Client Initial` UDP 载荷严格填充对齐至 **`1250` 字节**（`CHROME_PARROT_INITIAL_MTU = 1250`），且禁止与其它包粘连；
  - 客户端 `Initial` 空间起始包号从 **`1`** 开始（而非 `quinn` 默认的 `0`），在收到对端首个 ACK 之前，包号 `>= 2` 的后续 `Initial` 包使用 2 字节（`U16`）包号编码。
- **Chrome `QuicChaosProtector` 混沌分片（覆盖首次握手与会话恢复全场景）**：
  无论是携带后量子大公钥的双包首次握手，还是单包即可装下的会话恢复，发送引擎均模拟 Chrome/Quiche 的混沌保护器：将 `Initial` 包内的 `CRYPTO` 数据强制随机切分为 `5～7` 小段，混入 `2～6` 个 `PING` 帧与 `3～6` 段随机长度 `PADDING` 后彻底乱序洗牌封装，消除固定偏移量指纹。
- **QUIC Transport Parameters（传输参数）对齐**：
  - 锁定 Chrome 窗口与流上限：`max_idle_timeout = 30_000ms`、`initial_max_data = 15_728_640`（15 MB）、`initial_max_stream_data = 6_291_456`（6 MB）、`max_concurrent_bidi_streams = 100`、`max_concurrent_uni_streams = 103`、`max_datagram_frame_size = 65_536`；
  - 关闭 `grease_quic_bit`（保持首字节 Fixed Bit 不随机翻转），移除 `quinn` 特有的 `min_ack_delay` 与随机 `google_initial_rtt`；
  - 注入 Chrome 专属的 Google QUIC 参数 `google_connection_options = "ORIG"`，携带随机保留 GREASE 传输参数与 `version_information`，并对传输参数写出顺序做随机洗牌。

#### （2）TLS 1.3 `ClientHello` 密码学指纹对齐
- **后量子混合密钥交换（`X25519MLKEM768`）**：
  在 `rustls-jls` 中实现了纯 Rust FIPS 203 `ML-KEM-768` 与 `X25519` 组合的混合密钥组（`0x11ec`），并在 `key_share` 扩展中同时提供 `1216` 字节 `X25519MLKEM768` 公钥与 `32` 字节 `X25519` 传统公钥回退，支持的曲线组顺序锁定为 `[X25519MLKEM768, X25519, secp256r1, secp384r1]`。
- **密码套件与签名算法顺序**：
  密码套件固定为 `[TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256]`；签名算法列表对齐 **Chrome 155**（含后量子 ML-DSA 及经典 RSA/ECDSA/Ed25519 方案）。
- **Chrome 专属 TLS 扩展集合与随机乱序**：
  - 自动生成并挂载符合 RFC 草案格式的 **GREASE ECH**（`encrypted_client_hello`）扩展；
  - 携带新版 **ALPS**（`application_settings_new`，`0x44cd`，与 `alpn: ["h3"]` 联动）、**`trust_anchors`（`0xca34`）** 及 **Brotli 证书压缩声明**（`compress_certificate`）；
  - 剔除真实 Chrome 在 QUIC 中绝不会发送的冗余扩展（如 `extended_master_secret`、OCSP `status_request`、`ec_point_formats`、CA hints）；
  - 启用 TLS 扩展顺序随机洗牌（保持 PSK 扩展位于末尾）。

---

### 2. JLS 鉴权增强与主动探测/重放防御（`rustls-jls`）

ShadowQUIC 依赖 JLS 在 TLS 1.3 `ClientHello.random`（32 字节）与连接 IV 中嵌入基于 `username` / `password` 和整个 `ClientHello` 报文摘要计算的认证凭据：

1. **双代容量有界防重放过滤器（`JlsReplayFilter`）**
   服务端在内存维护 `current` 与 `previous` 两代哈希集合（单代上限 `32,768` 条，时间窗口 `7,200` 秒 / 2 小时）。任何已通过密码校验的 `ClientHello.random` 若在窗口期内被截获重放，服务端立即判定鉴权失败并无缝转入上游伪装流程，杜绝重放探测确认代理身份。
2. **失败零特征回退至真实上游（`jls-upstream`）**
   无论是密码错误、SNI 不匹配还是重放包，服务端均不会主动断开报错，而是将握手透明桥接至 `jls-upstream`（例如 `gateway.icloud.com:443` 或 `dl.google.com:443`），外部探测者拿到的证书、ALPN 与 HTTP/3 响应完全来自真实的苹果或谷歌服务器。

---

### 3. 服务端回包特征消除与上游动态对齐（Server-Side Anti-Fingerprinting）

即便客户端伪装得再像 Chrome，如果服务端回包带有明显的 `quinn` 默认痕迹，双向流量分析仍能识别异常。为此服务端默认开启了三项底层消除机制：

1. **启动自动探测学习上游指纹（`upstream_mimic`）**
   不同大厂 QUIC 服务器的 `Server Initial` 起始包号、SCID 长度、证书链 Brotli 压缩体积及传输参数各不相同（例如 Apple CDN 起始包号从 `0` 开始，Google GFE 从 `1` 开始）。服务端启动时会自动向配置的 `jls-upstream` 发送真实 QUIC Initial 探测包，提取起始包号、SCID 长度与部分传输参数并校准回包证书链的 Brotli 压缩长度，使正常连接与回退连接在握手阶段尽量保持一致。
2. **取消 `Server Initial` 零填充并与 `Handshake` 紧凑同包粘连（`realistic_server_initial`）**
   原生 `quinn` 会把 `Server Initial` 强行补 `0x00` 填满整个 UDP 包，导致握手回包膨胀且结构异于主流 CDN。改造后服务端取消了 `Server Initial` 尾部的零字节填充，在装完真实的 `ACK + ServerHello`（含后量子 `1120` 字节密文）后，直接在**同一个 UDP 数据报**尾部紧挨着粘连 `0xe0` 开头的 `Server Handshake` 加密包，与主流 HTTP/3 服务器回包结构完全一致。
3. **全流程 1-RTT 包长拟态与去除 `quinn` 暴露参数（`chrome-parrot` / `early_data_jitter`）**
   在客户端（默认 `chrome-parrot: true`）与服务端（默认 `early_data_jitter: true`）双向自动生效，覆盖连接全生命周期：
   - **轻载 / 尾包分桶填充（零大流开销）**：对不含后续积压数据（`!more_data_pending`）的 1-RTT `STREAM` / `DATAGRAM` 包（覆盖 DNS、聊天消息、小 API 请求、突发尾包，且同时作用于 `FEC_SRC` 与非 FEC 路径，在交互 QoS 分级判定之后执行以免误降级），按拟态桶 `[128, 256, 384, 512, 768, 1024, 1200]` 向上对齐并叠加 `0～23` 字节随机抖动（严格钳制于 `data_max_size` / 精确源符号预算，不引发超长修复包丢弃）。持续满载大流与 GSO 批发送保持 `0` 字节额外填充，纯 ACK / `FEC_FEEDBACK` / `FEC_TELEMETRY` 控制小包保持原样不膨胀；非尾包的早期 `offset < 2048` 流保留 `8～64` 字节随机抖动。
   - **`FEC_REPAIR` 修复包尺寸伪装**：大体积修复包（帧区 `>= 960` 字节）按约 `60%` 概率补齐至满 MTU、约 `40%` 概率均匀散布于剩余区间，消除与 `FEC_SRC` 之间固定偏移的双峰特征；小体积修复包（`< 960` 字节）与轻载流量复用同一套分桶 + 抖动策略。
   - 服务端同步关闭 `grease_quic_bit` 并移除 `min_ack_delay` 参数。

---

### 4. 按需连接池、无流量自动休眠与平滑五元组轮换

为了避免“单条 UDP 五元组长连接跑几天几夜”以及“家里没人上网时还在后台定时发心跳包”这两类典型代理特征，客户端连接池（`ShadowQuicClient`）设计为**完全按需驱动**：

1. **零流量零连接（无隐式心跳保活）**
   - `keep-alive-interval` 默认设为 `0`（关闭），`chrome-parrot: true` 也不会注入后台心跳。
   - 程序刚启动、或者家里连续 **30 秒**没有任何真实代理流量时，QUIC 连接会自然空闲超时断开；后台回收协程随即调用 `close_endpoint()` 释放本地 UDP 端口并清空缓存槽位，此时进程持有的远程 UDP 套接字数量为 **`0`**，链路上无任何往返包。
   - 当手机或电脑再次发起请求时，依托内存或磁盘持久化缓存（可选 `session-cache`）的 TLS 1.3 Session Ticket 通过 **0-RTT** 在全新随机本地 UDP 源端口上瞬间恢复连接并携带首包业务数据发出；若因长时间闲置或服务端重启导致旧票据失效触发 `0-RTT rejected`，客户端会自动将已读取的首包业务数据无缝重放到刚握手完成的 **1-RTT** 流上，零报错、零丢字节完成恢复。
   - **加密持久化 0-RTT 会话缓存（`session-cache`，仅客户端）**：配置路径后，使用基于凭证派生的 **AES-256-GCM** 密钥将 TLS 1.3 会话票据及温启动 RTT / 物理丢包估值（丢包估值按空闲时间每 15 分钟减半，低于 0.1% 清零）原子写入磁盘；票据出队采用 **LIFO（最新优先）**，任意路径遇到 `ZeroRttRejected` 时通过 `evict_tickets_before` 淘汰旧票据（保留 1-RTT 回退刚拿到的新票据），并对未确认 0-RTT 握手增加 **`5` 秒超时兜底**，防止服务端重启后首请求长时间卡顿。
   - 当日志级别为默认的 `warn` 且客户端未开启本地 `restful-api` 时，自动关闭每 10 秒一次的 `GetConnStats` 控制流轮询小包，确保隧道内 100% 只有纯粹的真实业务流量。
2. **多连接并发分流（`max-connections`）**
   支持配置多个并行槽位（如 `max-connections: 2`），新会话按轮询（Round-Robin）分配到不同槽位上，每个槽位独立绑定不同的本地 UDP 源端口，避免高并发流量集中在单一 UDP 五元组触发运营商 QoS 限速。
3. **带抖动的平滑五元组轮换与零中断排空（`connection-rotate-secs`）**
   - 每个槽位建立连接时会计算下一次轮换时间：`connection_rotate_secs × (85% ~ 115% 随机抖动)`（例如配置 `1200` 秒即在 `17～23` 分钟之间随机轮换，消除固定周期定时器特征）。
   - 到期后若有新请求到来，槽位无缝切换至全新本地 UDP 端口建立新连接；被替换下来的旧连接由 `ActiveStreamGuard` 引用计数守护——如果上面还有未结束的视频流或大文件下载，继续正常跑完不断流；一旦存量流归零（最长兜底 10 分钟），在 `0.3` 秒内主动关闭旧连接并彻底回收旧 UDP 端口，绝不泄漏句柄。

---

### 5. 高吞吐与家宽 PPPoE MTU 优化

1. **UDP 会话突发缓冲扩容 16 倍（`32 -> 512`）**
   在 `shadowquic/src/squic/inbound.rs` 与 `outbound.rs` 中，单条 UDP 会话的内部异步转发通道容量从原版的 `32` 个包提升至 **`512` 个包**，彻底消除刷 TikTok、YouTube 等高码率 HTTP/3 视频流时的瞬时突发丢包（`drop udp packet due to full channel`）。
2. **非对称路径 MTU 探测与上限控制（`initial-mtu` / `max-mtu`）**
   - 开启 `chrome-parrot: true` 时，客户端握手起步包长固定锁定为 `1250` 字节以保证指纹一致，握手完成后通过 DPLPMTUD 自动向上探测；
   - 若配置了 `max-mtu`（或显式设置了大于 `1250` 的 `initial-mtu`），探测上限会被安全钳制在该值以内；
   - 家宽 PPPoE 环境（物理链路层上限 `1492` 字节，扣除 `20B IPv4 + 8B UDP = 28B` 后最大 UDP 载荷为 `1464` 字节）下，下行自动探测稳定在 **`1452` 字节**（对应内层最大单包 QUIC/UDP 净荷约 `1422` 字节），兼顾零分片与满速吞吐。

### 6. 1-RTT GF(256) 自适应前向纠错（FEC）与 HARQ

为对抗跨境晚高峰 UDP 丢包而不引入固定带宽浪费，项目在 `quinn-proto-jls` 内实现了私有 1-RTT 前向纠错子层；本分支**默认开启 `fec.enabled: true`（`adaptive`、`max-redundancy: 0.35`）**，通过 `EnableFec(1)` 协商成功后生效（对接原版节点时自动降级关闭）：

1. **私有 1-RTT 帧类型（绝不出现在 Initial / Handshake / 0-RTT）**
   - `FEC_SRC = 0x3ec0`（ack-eliciting）：标记受保护的 1-RTT 源包序号（`source_id`）；
   - `FEC_REPAIR = 0x3ec1`（ack-eliciting）：携带基于 GF(256) Cauchy 系数生成的滑动窗口线性组合修复包（`base_id`、`window_len`、`seed`、`data`）；
   - `FEC_FEEDBACK = 0x3ec2`（non-ack-eliciting）：回传 `cumulative_id`、32 位 `recovered_mask` 与 32 位 `missing_mask`；
   - `FEC_TELEMETRY = 0x3ec3`（non-ack-eliciting，v2+）：同步对端修包/重复抑制计数；
   - `FEC_V3_ANNOUNCE = 0x3ec4`（non-ack-eliciting，v3+）：客户端在 1-RTT 中宣告服务端可启用 v3 下行交织与窗口 32 解码；
   - `FEC_DELIVERY = 0x3ec5`（non-ack-eliciting，v4+）：客户端向服务端回传四个按连接累计的 QUIC 变长整数，依次为已结算源包数、结算时仍缺失的源包数、含非空 STREAM 数据的恢复源包数、其中至少补入一个新字节的源包数。只在计数变化后搭载已有 1-RTT 包，两次报告至少间隔 2 秒；丢失的报告可由后续累计值补齐，空闲或关闭前的最后一段可能尚未上报。服务端只在自适应模式下使用有效的报告增量微调主动大流冗余，不用于 HARQ 或拥塞控制。
2. **编码、调度与拥塞保护**
   - **滑动窗口与尾包保护**：`window-size` 支持 `2..=32`（默认 `16`；v2 对端自动钳制到 `24`，超过 24 需协商 FEC v3），`tail-repair: true` 在突发队列排空时补发尾包修复帧；
   - **多级自适应交织（FEC v3）**：连续丢包长度 3–5 使用 stride 2，6–8 使用 stride 3，≥9 使用 stride 4；交织时窗口自动扩展到 32，并保持较长的突发记忆（64/96/128 个 ACK）以覆盖下一次突发；客户端通过 `FEC_V3_ANNOUNCE`（`0x3ec4`，非 ack-eliciting）在协商 v3 后宣告能力，使服务端下行也启用 v3；对 v2 节点始终只发送 stride 2。
   - **交互优先调度**：1-RTT 数据面按“控制帧（ACK/FEC_FEEDBACK/控制）> 交互数据与紧急修复 > 大流数据 > 大流 FEC_REPAIR”发包；新建 TCP 流前 64 KiB 标记为交互优先级，之后降级为大流；DATAGRAM 载荷 ≤600 字节进入交互队列并在缓冲区压力下优先保留大流数据报之外的小包；大流修复包让位于交互数据，但最多跳过 2 个后续大流数据包后强制发送。
   - **GF(256) SIMD**：nibble 查表乘法在 ARM64 上走 NEON `vqtbl1q_u8`，在 x86_64 上走运行时检测的 AVX2 `vpshufb`，并保留逐字节标量回退。
   - **自适应与固定模式**：`mode: adaptive`（默认）根据物理丢包 EWMA 动态调整冗余率，上限为 `max-redundancy`（`0.0..=0.50`，默认 `0.35`）；大流物理丢包 `>= 2%` 启动、交互/小包 QoS 分级 `>= 0.5%` 启动，低丢包期自动降为 `0%`；`mode: fixed` 使用 `fixed-redundancy`；
   - **HARQ 与 BBR 误降速抑制**：接收端原地恢复丢失源包后立即通过 `FEC_FEEDBACK` 回报；针对孤立单包位于窗口头且 `cumulative_id` 已被推进的情况，`take_feedback` 会最多回退 `16` 个 ID 保留 `recovered_mask`（同时保证后半 `16` 位完整上报活跃空洞），使发送端能及时取消对应 `STREAM` 无用重传并抑制 BBR 误降速；
   - **交付率限速器退让（Policer Backoff）与路径迁移**：检测到发包提速但交付率持平（典型 ISP/云厂商令牌桶限速）时自动温和降低大流冗余（保留交互流保护底线），并在路径迁移时重置 RTT 基线与清理超长待发修复包。
   - **大流自适应退让**：按至少 24 个包、至少 500 ms 且不少于两倍平滑 RTT 的周期，对比修复包与其他包丢失率、修复压力、非修复包交付速率及 RTT。无排队或限速器信号时，吞吐停滞退让要求连续两个周期都有持续发送需求，且修复包发送速率上升，不能仅因数据量减少导致修复占比升高而退让。每周期至少 12 个大流源包发出后仍有数据排队，且这些包占非修复包至少一半、发送跨度达到周期的 1/3，才视为需求持续。同一共享带宽组内，本连接交付速率下降超过 10%、组总速率保留至少 95% 且其他连接补上至少一半降幅时，按分流处理。统计依据为同一时间段内物理确认的非修复包字节，不是应用层测速。
   - **退让与恢复**：普通压力需连续两周期确认，每次把效率系数降低 0.2；修复包明显偏丢且丢失率达 75%，或修复压力增大且出现可信的至少 15% 交付下降时立即减半。效率系数最低 0.2，不是固定冗余下限。压力解除后保持两周期，可比且稳定的负载下每周期恢复 0.1 或 0.2。低负载或分流时，收到非修复包确认且无拥塞迹象才试加 0.05，下一周期验证，不连续叠加。试探后出现排队、限速、修复压力、可信的交付下降、无非修复包确认，或非修复包丢失率增加至少 10 个百分点（前后各至少 24 个非修复包），撤销试探并重新保持两周期。完整有效周期没有任何确认时暂停大流主动修复，收到物理确认后解除。独立的 RTT 与限速器保护仍可把目标降至零。交互流不受大流效率退让及下行反馈微调影响。
   - **v4 下行反馈**：仅按同一连接的近期累计差值决策。第一份只建立基线，间隔不足 1.5 秒不叠加，超过 6 秒或路径迁移重新建立基线。至少 128 个已结算源包且 8 个含 STREAM 数据的恢复包才可调整。残余率 ≥5%、及时率 ≥85%，且有交付基线、无拥塞或退让迹象时尝试增加；残余率 ≤1%、及时率 ≤50% 时减少；其他有效区间向中性值回归。每步相对基础预算 5%，倍率限制在 0.90–1.10，始终受 `max-redundancy` 限制。样本不足或过期回到 1.0。旧版对端、固定冗余模式不依赖反馈，帧格式不变。
   - **精确 MTU 帧预算与路径 MTU 收缩清理**：按当前 1-RTT 帧空间与最坏 `FEC_REPAIR` 头长度精确计算源符号最大原始负载，生成的修复帧必然落在 MTU 帧预算内；当路径 MTU 因黑洞检测或对端 `max_udp_payload_size` 收缩时，主动清理队列中已超限的修复帧并裁剪无法再被预算内修复覆盖的旧源符号窗口，`dropped_oversized_repairs` 保持为 `0`。
3. **高丢包 GSO 稳定性加固**
   - `FEC_SRC` 源包符号推迟至 `PacketBuilder::finish_with_fec`（全部填充完成后、加密前）按最终明文精确编码；
   - GSO 组批遇到短于 `segment_size` 的 `FEC_SRC` 包时提前截断批次，避免尾随补零；
   - `poll_transmit` 首包小于 `MIN_PACKET_SPACE`（`81` 字节，如独立 `FEC_FEEDBACK` 小包）时直接单包发送，防止压缩后续 GSO 批尺寸；
   - 解码异常恢复负载降级为 `warn!` 跳过，避免单个畸形帧导致整条 QUIC 连接关闭。

---

## 四、推荐生产环境配置参考

### 1. 路由器 / 客户端配置（`/etc/shadowquic/config.yaml`）

```yaml
inbound:
  type: socks
  bind-addr: "127.0.0.1:1089"

outbound:
  type: shadowquic
  addr: "YOUR_SERVER_IP:443"
  username: "YOUR_USERNAME"
  password: "YOUR_PASSWORD"
  server-name: "gateway.icloud.com"   # 必须与服务端 jls-upstream 域名一致
  alpn: ["h3"]
  chrome-parrot: true                 # 开启 Chrome 155 QUIC + TLS + PQ 指纹拟态（握手起步包长自动锁定 1250）
  session-cache: "/tmp/shadowquic-session.bin" # AES-256-GCM 加密持久化 0-RTT 票据与温启动 RTT/丢包估值
  max-connections: 2                  # 最多保持 2 条并行 QUIC 隧道（不同本地 UDP 端口）
  connection-rotate-secs: 1200        # 活跃时约每 20 分钟（±15% 随机抖动）平滑换新端口
  # keep-alive-interval: 0            # 默认即为 0（关闭保活，30 秒无流量自动断开并释放全部 UDP 端口）
  # initial-mtu: 1360                 # chrome-parrot 开启且已设 max-mtu 时不使用此项
  max-mtu: 1452                       # IPv4 PPPoE 零分片满载探测上限（1452 + 28B IP/UDP头 = 1480 <= 1492）
  mtu-discovery: true
  blackhole-detection: true
  congestion-control: bbr
  # shared-bandwidth: true            # 按此出站共享以下两个方向的额度
  # max-upload-bandwidth: 36000000    # 上行发送速率，单位 bit/s
  # max-download-bandwidth: 280000000 # 下行发送速率，单位 bit/s
  zero-rtt: true
  gso: true
  over-stream: false                  # UDP 走原生 QUIC Datagram，低延迟无队头阻塞
  fw-mark: 255                        # OpenWrt 路由器配合 PassWall / PassWall2 本机透明代理时必填，防止死循环
  fec:
    enabled: true                     # 本分支默认 true；对接原版节点会自动降级
    mode: adaptive                    # adaptive | fixed
    max-redundancy: 0.35              # 0.0..=0.50（默认 0.35）
    window-size: 16                   # 2..=32（默认 16；>24 需要 FEC v3）
    tail-repair: true
    harq: true

log-level: warn
```

默认按单条连接限速。`max-upload-bandwidth` 由终端 BBR 执行，`max-download-bandwidth` 由 VPS 的 BBR 执行。单连接模式下，VPS 拒绝下行封顶或协商超时时，终端记录警告并继续连接。省略字段或填 `0` 可关闭该方向的封顶。整数采用十进制 bit/s，例如 `36000000` 对应 36 Mbps。字符串后缀 `K`、`M` 和 `G` 沿用配置解析器的 1024 进制。

设置 `shared-bandwidth: true` 后，同一客户端进程中该出站的在用连接和轮换期间仍在传输的旧连接按方向共享额度。一条连接有流量时可用完整发送额度，多条连接同时发送时共用额度。使用同一账号的其他设备各有自己的组。服务端下行共享范围为同一个 VPS 进程的同一个入站。终端和 VPS 都需升级，启用限速的一侧使用 BBR。VPS 无需填写终端带宽值。共享下行协商失败时，该连接不会交给代理流使用。

共享预算为同组其他连接上的短 TCP 流和小 QUIC Datagram 预留发包机会。TCP 流每个方向累计写入 64 KiB 后降为大流量优先级。小 QUIC Datagram 的大小上限为 600 字节，含代理封装头。配置限制 QUIC 的发送速率，应用有效吞吐受协议开销、FEC、RTT 和拥塞影响。

ShadowQUIC 在每条 QUIC 连接的本地发送窗口中为普通和交互流保留 `min(64 KiB, send-window / 16)` 的写入空间，防止降级后的大流占满缓冲区。只有预留空间可用时，等待写入的大流继续等待，普通和交互流可以先写入。此机制与共享限速独立，不增加内存上限，也不绕过对端流量控制、拥塞控制或带宽限速。无需额外配置，升级发送端即可生效。

#### 直达 VPS 测速

```sh
shadowquic -c config.yaml speed-test --outbound shadowquic-outbound --seconds 30
```

客户端会用系统 DNS 解析 VPS 地址，并直连同一个 VPS。先后使用一条连接和两条并发连接，各测一次上传和下载。`--seconds` 指每轮有效负载的测量时长，可设为 2–60 秒。旧版测速服务端支持最多 30 秒和回显 RTT。单连接轮次在该连接上发小请求，双连接轮次在第二条连接上发。测速沿用该出站的带宽及 FEC 配置。

输出包含有效吞吐、QUIC RTT、发送端丢包和限速等待。小请求报告 750 ms 内回复的 p99、超过 750 ms 的比例，以及迟到回复和 3 秒内无回复的数量。分段计时分别给出终端和 VPS 从登记探针到首个 QUIC 包进入发送流程的时间，以及拥塞窗口、本地 pacing 和共享额度各自阻塞发包的时间。终端还报告 `Request write_all`，即小请求全部写入 QUIC 的耗时；它与首包计时重叠，不应相加。VPS 还报告解码请求到准备回复的耗时。余下的往返时间含网络、操作系统队列及接收处理，不能直接拆为上下行单程时延。两端使用各自的单调时钟。当前传输层的逐流计时支持 BBR，其他拥塞控制仍可报告回显 RTT 和 VPS 处理耗时。

### 2. VPS / 服务端配置（`/etc/shadowquic/server.yaml`）

```yaml
inbound:
  type: shadowquic
  bind-addr: "[::]:443"
  users:
    - username: "YOUR_USERNAME"
      password: "YOUR_PASSWORD"
  jls-upstream:
    addr: "gateway.icloud.com:443"    # 启动时自动探测学习该上游的指纹特征，鉴权失败透明回退至此
  alpn: ["h3"]
  initial-mtu: 1360
  min-mtu: 1280
  mtu-discovery: true
  blackhole-detection: true
  congestion-control: bbr
  zero-rtt: true
  gso: true
  fec:
    enabled: true                     # 本分支默认 true；对接原版节点会自动降级
    mode: adaptive                    # adaptive | fixed
    max-redundancy: 0.35              # 0.0..=0.50（默认 0.35）
    window-size: 16                   # 2..=32（默认 16；>24 需要 FEC v3）
    tail-repair: true
    harq: true

outbound:
  type: direct
  dns-strategy: prefer-ipv4

log-level: "warn"
```

### 3. 同 IP 共存自建网站时的 TCP 443 四层透明分流配置（消除 TCP/UDP 身份分裂）

当同一台 VPS 的 UDP 443 运行 ShadowQUIC（伪装 `gateway.icloud.com`）、而 TCP 443 同时运行自建 Nginx 网站时，使用 Nginx `stream` 模块（`ngx_stream_ssl_preread_module`）在四层预读域名分流：
- 仅当来访域名匹配自有合法域名时才转入本机内部 HTTPS 端口 `127.0.0.1:10443`；
- 任何纯 IP 扫描、`gateway.icloud.com` 关联探测或未知域名试探，均原封不动透明桥接至真实的 `gateway.icloud.com:443`，使全网扫描器在 TCP 443 与 UDP 443 上看到的始终是同一台苹果官方服务器。

1. **四层分流配置（如 `/www/server/panel/vhost/nginx/tcp/sni-router-443.conf`）**：

```nginx
resolver 127.0.0.53 valid=300s ipv6=off;
resolver_timeout 3s;

map $ssl_preread_server_name $use_local_pp {
    hostnames;
    .your-domain.com  1;
    default           0;
}

server {
    listen 127.0.0.1:10442;
    proxy_pass 127.0.0.1:10443;
    proxy_protocol on;
}

map $use_local_pp $final_tcp443_target {
    1        127.0.0.1:10442;
    default  gateway.icloud.com:443;
}

server {
    listen 443;
    listen [::]:443 ipv6only=on;
    ssl_preread on;
    proxy_connect_timeout 5s;
    proxy_timeout 3600s;
    proxy_pass $final_tcp443_target;
}
```

2. **内部 HTTPS 站点注意事项**：
   - 将自有域名站点的 `listen 443 ssl;` 改为 `listen 127.0.0.1:10443 ssl proxy_protocol;`；
   - 加上 `set_real_ip_from 127.0.0.1; real_ip_header proxy_protocol;` 还原真实访客 IP；
   - 加上 `port_in_redirect off; absolute_redirect off;`，避免 `301`/`302` 跳转时把内部中转端口 `10443` 带入浏览器地址栏。

---

## 五、关键参数与并发容量速查表

| 指标项 | 当前生效值 / 计算规则 | 备注说明 |
| --- | --- | --- |
| 无人上网时底层 UDP 连接数 | **`0` 条** | 连续 `30` 秒无真实流量自动断开并关闭本地 UDP 端口 |
| 活跃上网时底层 QUIC 隧道上限 | **`max-connections`（如 `2` 条）** | 每条隧道独占 1 个随机本地 UDP 源端口 |
| 单条隧道最大并发代理会话数 | **`1,000` 个**（服务端 `max-concurrent-bidi-streams` 默认值） | 每个 TCP 连接或每个客户端源端口的 UDP 关联占 1 个双向流 |
| 双隧道总并发代理会话上限 | **`2 × 1,000 = 2,000` 个** | 超出时自动等待空闲流，不会直接拒绝报错 |
| 单会话 UDP 突发缓冲队列 | **`512` 个数据报** | 双向独立缓冲，专为 HTTP/3 短视频与高码率流媒体突发设计 |
| 五元组平滑轮换周期 | **`1020 ～ 1380` 秒**（当 `connection-rotate-secs: 1200`） | 带 `±15%` 随机抖动，旧连接等存量流结束后自动销毁 |
| JLS 防重放记忆窗口 | **最少 `2` 小时 / 单代 `32,768` 次握手** | 拦截重放的 `ClientHello` 会被静默导向 `jls-upstream` |

---

## 六、回归测试与编译验证命令

所有魔改特性均配有自动化单元与报文级解密校验测试（位于 `shadowquic/src/shadowquic/quinn_wrapper/wrapper.rs` 等模块），修改代码后可通过以下命令一键核验：

```bash
# 1. 运行 quinn-proto-jls 协议栈单元测试（含 GF(256) 编解码、单包窗口头 HARQ 反馈、Policer Backoff）
cargo test --manifest-path quinn-proto-jls/Cargo.toml --lib

# 2. 运行全量库测试（含 Chrome ClientHello 逐字节校验、后量子密钥协商、Server Initial 粘连解密、防重放、0-RTT 被拒无损重放、持久化 session-cache 淘汰与 30s 空闲自动断连测试）
cargo test -p shadowquic --lib

# 3. 运行 FEC 丢包恢复与多流变长 GSO 回归集成测试
cargo test -p shadowquic --test fec_loss_recovery -- --nocapture

# 4. 单独运行魔改协议与指纹拟态专项测试
cargo test -p shadowquic --lib quinn_wrapper::wrapper::tests

# 5. 代码格式与静态检查
cargo fmt --all -- --check
cargo clippy -p shadowquic --all-targets
```
