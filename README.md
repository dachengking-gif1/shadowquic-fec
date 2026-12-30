# ![image](./logo.svg)

 A 0-RTT QUIC Proxy with SNI camouflage 

## Fork 说明 / Fork & Custom Enhancements

> **非官方修改版 / Unofficial Fork**：本仓库基于 [spongebob888/shadowquic](https://github.com/spongebob888/shadowquic)（MIT 许可证，原作者版权声明完整保留于 [LICENSE](./LICENSE)）进行二次开发，并在内嵌的 `quinn-proto-jls` 与 `rustls-jls` crate 中实现了对应的传输层与 TLS 扩展。如遇本分支新增功能（FEC、会话缓存、监控接口等）相关问题，请在本仓库提交或自行排查，**勿打扰上游原作者**。

### 相对原版的主要新增与改进

1. **1-RTT GF(256) 自适应前向纠错（FEC v2/v3）与 HARQ**
   - Cauchy 滑动窗口喷泉码原地修包、尾包保护（`tail-repair`）、交互/大流 QoS 分级调度；
   - 突发丢包自适应交织编码（连续 3 包丢失或 `missing_mask` 触发，FEC v3 按突发长度自动提升 stride 2/3/4、窗口扩至 32，抗连续 12+ 包突发黑洞；FEC v2 保持 stride-2 + 窗口 24 兼容），通过 `EnableFec(4)` 自动协商并回退兼容 `v3`/`v2`/`v1` 节点；
   - HARQ 早停与重传取消（含单包窗口头恢复反馈修复）、FEC 感知 BBR 误降速抑制、交付率限速器识别退让（Policer Backoff）；
   - 自适应大流 FEC 对比修复包和普通包的损失、交付速率与 RTT，并结合发送时的排队情况和同一共享带宽组的交付变化，减少低负载、连接间分流引起的误退让。负载不足时小步试探恢复，效果恶化则撤销试探。v4 接收端增量反馈可在配置上限内微调下行预算；`GET /api/v1/fec_stats` 的 `bulk_control` 按连接展示基础目标、调整后目标与原因。固定模式及交互流不使用反馈调节；
   - 精确源符号 MTU 预算与路径 MTU 收缩清理，避免发送超长 `FEC_REPAIR`；
   - 通过协议协商自动启用，与原版客户端/服务端保持向后兼容。
2. **双栈 / 多地址主备切换与健康路由（`extra-addrs` + `multi-addr-mode`）**
   - 支持配置 `extra-addrs`（或域名双栈解析）与 `multi-addr-mode`（默认 `failover`：全部连接槽优先走主地址，仅主地址故障/超时时透明切换至备地址热备并在冷却到期后自动回切；可选 `active-active`：多槽并发分流并按丢包与 RTT 评分择优）；
   - 探测失败或 0-RTT 黑洞超时自动进入指数退避冷却（30s → 300s）并当次请求透明故障切换。
3. **高丢包 GSO 稳定性加固**
   - `FEC_SRC` 推迟至全部填充完成后按最终明文精确编码；
   - 短于 `segment_size` 的 `FEC_SRC` 自动截断 GSO 批、`segment_size < MIN_PACKET_SPACE` 独立小包直接单发；
   - 异常恢复负载降级为告警跳过，避免单个异常帧拖断整条连接。
4. **AES-256-GCM 持久化 0-RTT 会话缓存（`session-cache`）**
   - 跨客户端重启持久化加密的 TLS 1.3 会话票据及温启动 RTT / 丢包估值；
   - LIFO 最新票据优先、失效票据自动淘汰，并为未确认 0-RTT 握手提供 5s 超时兜底；
   - 缓存的物理丢包估值按空闲时间指数衰减（每 15 分钟减半），避免昨晚高峰丢包长时间污染重连后的前几秒。
5. **协议隐蔽性与伪装增强**
   - Chrome PQ 指纹、全流程 1-RTT 包长拟态（`FEC_REPAIR` 大包向满 MTU/宽区间对齐消除双峰分布、轻载/尾包按 `[128, 256, 384, 512, 768, 1024, 1200] + 0..23B` 分桶填充，大流 GSO 零额外开销）、连接轮换等（详见 [document/custom-protocol.md](./document/custom-protocol.md)）。
6. **双向 FEC 遥测同步、BBR 带宽估算与监控页**
   - 新增私有 1-RTT 帧 `FEC_TELEMETRY`（`0x3ec3`，非 ack-eliciting）双向同步对端 `recovered_packets` / `suppressed_duplicates`；
   - 新增私有 1-RTT 帧 `FEC_V3_ANNOUNCE`（`0x3ec4`，非 ack-eliciting）在协商 v3 或更高版本后启用服务端 v3 发送能力；
   - 内置 `/fec` 面板、REST 接口与分钟历史提供修复后残余丢失率、及时修复率和发送端 FEC 字节开销占比。下行接收统计需两端协商 v4，由客户端通过 `FEC_DELIVERY`（`0x3ec5`）回传；旧版对端或没有样本时对应比率为空。
   - `GET /api/v1/fec_stats`、`GET /api/v1/fec_history`（24h 分钟级 1440 点环形缓存）新增对端修包、突发交织、修复包率/修复包丢失率/有效吞吐（`total_goodput_bps`）与效率退让计数、BBR 估算带宽（`total_bbr_bandwidth_bps` / `max_bbr_bandwidth_bps` / `min_rtt_ms`），内置 `GET /fec` 与 Squirrelboard 插件同步展示。
7. **交互优先调度与 GF(256) SIMD 加速**
   - 1-RTT 发包按“控制帧 > 交互数据/紧急修复 > 大流数据 > 大流 FEC_REPAIR”分层；新建流前 64 KiB 为交互优先级，大流写入时为普通和交互流保留最多 64 KiB 的本地发送窗口，小 UDP 数据报（≤600 字节）进入交互队列，大流修复包按有限跳过量穿插发送；
   - GF(256) nibble 查表乘法在 ARM64 上使用 NEON `vqtbl1q_u8`，在 x86_64 上使用运行时检测的 AVX2 `vpshufb`，标量路径保留为回退。

### 策略预设与体检命令

配置顶部可设置 `profile: balanced | speed | stealth`，仅填充 YAML 中**未显式填写**的 ShadowQUIC 字段（显式值始终优先）：`balanced` 为默认均衡策略，`speed` 降低 FEC 冗余并延长连接轮换间隔，`stealth` 使用 24 窗口并缩短轮换间隔至 900 秒。

```bash
shadowquic -c client.yaml diag                 # 握手/路径探测并输出推荐 YAML 片段
shadowquic -c client.yaml diag --no-active     # 只做被动配置检查
shadowquic -c client.yaml diag --probe-kib 256 # 控制每个候选地址的回显探测流量
```

`diag` 会对解析出的 IPv4/IPv6 候选地址逐个建立 ShadowQUIC 连接，协商 FEC 版本，通过私有 `DiagEcho` 控制扩展做有界回显探测（服务端需为同版本），输出 RTT、路径 MTU、丢包率、BBR 估计与主备建议；旧服务端不支持回显时会标注并仍输出握手与配置诊断。

```bash
shadowquic -c client.yaml speed-test --outbound shadowquic-outbound --seconds 5
```

`speed-test` 直达 VPS，分别测量一条和两条 QUIC 连接的上传、下载、丢包、限速等待时间和满载小请求 p99。开启 `shared-bandwidth: true` 后，同一出站的连接共用配置的上下行额度。VPS 需支持测速和共享下行扩展。详见 [终端配置和测速](./document/custom-protocol.md#直达-vps-测速)。

### 默认开启说明 & 最小配置示例

本分支默认开启以下魔改特性（均可按需在 YAML 中显式设为 `false` / `0` 关闭；FEC 会在握手协商时自动兼容原版节点并优雅降级）：
- `fec.enabled: true`（`mode: adaptive`、`max-redundancy: 0.35`、`window-size: 16`、`tail-repair: true`、`harq: true`）
- `chrome-parrot: true`、`max-connections: 2`、`connection-rotate-secs: 1200`（客户端）
- `session-cache` 因路径与操作系统相关，代码默认不启用，已在 [client.yaml](./shadowquic/config_examples/client.yaml) 示例中开启

```yaml
# 客户端（outbound）与服务端（inbound）均默认启用 fec；session-cache 仅客户端使用
session-cache: "shadowquic-session.bin" # client only
fec:
  enabled: true
  mode: adaptive          # adaptive | fixed
  max-redundancy: 0.35    # 0.0..=0.50 (default 0.35)
  window-size: 16         # 2..=32 (default 16; >24 requires FEC v3)
  tail-repair: true
  harq: true
```

---

 - UDP Friendly with minimum header
 - Full Cone
 - QUIC based 0-RTT
 - [User Management](./document/api.md)
 - [Local REST API](./document/restful-api.md)
 - [DNS services](./document/dns.md)
 - [TUN inbound](./document/tun.md)
 - [Custom Protocol & Stealth Enhancements (CN)](./document/custom-protocol.md)
 - SNI camouflage with any domain (powered by [JLS](https://github.com/JimmyHuang454/JLS))
    - Anti-hijack
    - Resisting active detection
    - Free of certificates

## Building from Source

```bash
cargo build --release -p shadowquic
./target/release/shadowquic --help
```

Prebuilt binaries for this fork are published under [GitHub Releases](https://github.com/dachengking-gif1/shadowquic-fec/releases).

## Building with Nix

Build the native package with `nix build`. On Linux, build a static musl binary
for the host architecture with:

```bash
nix build .#musl
./result/bin/shadowquic --help
```

## Usage
### Client
```bash
$ shadowquic -c client.yaml
```

Example config: [client.yaml](./shadowquic/config_examples/client.yaml)

### [Clash-rs](https://github.com/Watfaq/clash-rs)
```yaml
# config.yaml
{
  name: "node_name",
  type: shadowquic,
  server: "1.1.1.1",
  port: 1443,
  username: "my_name",
  password: "my_password",
  server-name: "cloudflare.com"
}
```

### Server
#### Installation Script (Linux)
```bash
$ curl -L https://raw.githubusercontent.com/dachengking-gif1/shadowquic-fec/main/scripts/linux_install.sh | bash
```
This script will:
- Install `shadowquic` to `/usr/local/bin/` (from this fork's [Releases](https://github.com/dachengking-gif1/shadowquic-fec/releases))
- Generate random credentials and config at `/etc/shadowquic/server.yaml` (with FEC enabled by default)
- Setup and start `shadowquic@server` systemd service
```bash
$ systemctl start shadowquic@server
$ systemctl stop shadowquic@server
```

#### Manual Usage
```bash
$ shadowquic -c server.yaml
```

Example config [server.yaml](./shadowquic/config_examples/server.yaml)

Configuration detail can be found in [Documentation (Upstream)](https://spongebob888.github.io/shadowquic/main/configuration/)

Use `inbounds` and `outbounds` lists. Every endpoint requires a nonempty `tag`,
unique within its list. All inbounds run concurrently and route through the
outbound named by `router.default-outbound`; if omitted, the first outbound in the list
is used. For example:

```yaml
inbounds:
- type: socks
  tag: local-socks
  bind-addr: "127.0.0.1:1080"
- type: socks
  tag: second-socks
  bind-addr: "127.0.0.1:1081"
outbounds:
- type: direct
  tag: direct
- type: socks
  tag: upstream
  addr: "127.0.0.1:1082"
router:
  default-outbound: direct
```

Both listeners above use `direct`. Additional outbounds are available by tag;
API commands select one with `api --outbound TAG`. Existing singular
`inbound`/`outbound` configs continue to work unchanged. Each object becomes a
single-entry list; omitted tags default to `inbound` and `outbound`, respectively.
Explicit tags are preserved. List entries still require tags, and specifying both
the singular and plural key for the same direction is an error.

With the `plugin` feature, configure request routing with either inline Lua source
or a script file:

```yaml
router:
  src: |
    return function(ctx) return "direct" end
```

```yaml
router:
  path: router.lua
```

Set only one of `src` and `path`. Without a script, requests use
`router.default-outbound`, or the first outbound if it is omitted. Selecting a
default outbound does not require the `plugin` feature. File paths resolve from
the process working directory.
Changes reload automatically for subsequent requests.
Read or script-loading errors are logged and the last working
router stays active. A successful reload resets Lua script state; existing
connections are unaffected. Inline `src` scripts are not watched.

The script returns a function that receives the request context and returns a
configured outbound tag, or `nil, error_message` to reject the request. See the
[router configuration reference](https://spongebob888.github.io/shadowquic/main/configuration/router/)
for context fields and destination rewriting.

## Other Clients
- [husi](https://github.com/xchacha20-poly1305/husi)
- nekobox: [usage](./document/clients/windows.md)
- v2rayN: [usage](./document/clients/windows.md)
- [QuicProxy](https://github.com/RealBikiniBottom/QuicProxy): GUI and core
- mihomo

## Other Servers
- [docker (Upstream)](https://github.com/spongebob888/shadowquic/pkgs/container/shadowquic): example [compose file](./shadowquic/config_examples/compose.yaml)
- [QuicProxy](https://github.com/RealBikiniBottom/QuicProxy): GUI and core
- mihomo
## Protocol
[PROTOCOL](./PROTOCOL.pdf)

## Interop
[ShadowQUIC Interop](https://spongebob888.github.io/shadowquic_interop)

## Acknowledgement
 * [spongebob888/shadowquic](https://github.com/spongebob888/shadowquic) (Upstream project)
 * [JLS](https://github.com/JimmyHuang454/JLS)
 * [TUIC Protocol](https://github.com/tuic-protocol/tuic)
 * [TUIC Itsusinn fork](https://github.com/Itsusinn/tuic)
 * [leaf](https://github.com/eycorsican/leaf)
 * [clash-rs](https://github.com/Watfaq/clash-rs)
