# NeXT-Server

SSPanel 节点服务端。面板下发节点与用户，服务端负责 inbound 构建、用户同步、流量/在线 IP/审计上报。协议层基于 Xray 兼容内核（fork，`go.mod` 中 `replace` 锁定版本，构建需 Go 1.27.3+）。

## 架构

```mermaid
flowchart LR
    Panel[SSPanel] -->|mod_mu API<br/>node / user / rule| Controller
    subgraph NeXT-Server
        Controller[Controller<br/>同步 · 限速 · 设备限制 · 审计]
        Inbound[Inbound<br/>8 协议]
        Dispatcher[mydispatcher<br/>sniffing · 路由 · 统计]
        Outbound[Outbound<br/>freedom / socks / ...]
        Controller --> Inbound
        Inbound --> Dispatcher --> Outbound
    end
    Client[客户端] --> Inbound
    Outbound --> Internet[Internet]
    Controller -->|traffic / online IP / illegal| Panel
```

同步周期默认 60s（`UpdatePeriodic`，ETag 增量）。面板改节点配置后，服务端只重建该节点 inbound，其余节点不受影响；该节点现有连接在重建瞬间断开一次，改配置请挑低峰。用户增删走 UserManager 动态增删，不重建 inbound，不断连。

## 面板协议矩阵

| sort | 协议 | 传输 | security | 凭据 | 备注 |
|---|---|---|---|---|---|
| 0 | Shadowsocks | tcp/udp | — | 用户 `passwd` | 单端口多用户，加密按**节点** `method` 下发 |
| 1 | Shadowsocks2022 | tcp/udp | — | 用户 `passwd`（PSK） | `method` 决定 PSK 长度 |
| 2 | Trojan | tcp/ws/grpc/httpupgrade/xhttp | tls/reality/none | 用户 UUID | 默认 tls |
| 3 | VMess | tcp/ws/grpc/httpupgrade/xhttp/mkcp | tls/reality/none | 用户 UUID | 仅 AEAD（alterId=0） |
| 4 | VLESS | tcp/ws/grpc/httpupgrade/xhttp | tls/reality/none | 用户 UUID | REALITY + `xtls-rprx-vision` |
| 5 | AnyTLS | tcp | tls/reality | 用户 UUID | padding scheme 下发 |
| 6 | Hysteria2 | QUIC/UDP | tls | 用户 UUID | ALPN `h3`，默认 BBR 不限速 |
| 7 | TUIC | QUIC/UDP | tls | 用户 UUID | ALPN `h3` |

内核注册的其余协议（http、socks/mixed、wireguard、masque、dokodemo-door、tun、loopback、dns、freedom、blackhole）不走面板，用 `custom_inbound.json` / `custom_outbound.json` 配置。http/socks5 入站模板在一键脚本菜单 14。

已移除（内核上游删除，非本程序选择）：VMess `http`/`h2`/`quic` 传输（面板节点自动迁移 xhttp，客户端须同步改）、Shadowsocks `none`/`plain` 加密、TLS `allowInsecure`（改 `pinnedPeerCertSha256`）。

## 安装

```bash
bash <(curl -Ls https://raw.githubusercontent.com/ascccx/NeXT-Server-Xray/main/next-server.sh)
```

脚本自动识别 amd64/arm64、拉取最新 Release、生成 systemd unit。菜单 14 是面板 `custom_config` 模板（含 REALITY 密钥对自动生成、http/socks5 入站模板）。

快捷部署（非交互，面板节点编辑页可一键复制命令）：

```bash
bash <(curl -Ls https://raw.githubusercontent.com/ascccx/NeXT-Server-Xray/main/next-server.sh) deploy <节点ID> <面板地址> <ApiKey>
```

自动安装/更新、生成配置（NodeType: auto）与自签证书、启动服务。机器上已有节点时合并进现有配置：新节点追加，已有节点只更新面板地址与 ApiKey，不覆盖其他节点。

手动安装：Release 下载 `NeXT-Server-v<版本>-linux-<架构>.tar.gz`，解压得 `next-server` 二进制与 `config/` 示例，用 `sha256sums.txt` 校验。

## 最小配置

`config.yml` 一个节点只需面板地址、密钥、节点 ID；协议与证书都可由面板下发：

```yaml
DnsConfigPath: /etc/next-server/dns.json
Nodes:
  - PanelType: "sspanel-old"
    ApiConfig:
      ApiHost: "https://panel.example.com"
      ApiKey: "<api-key>"
      NodeID: 1
      NodeType: auto
    ControllerConfig:
      UpdatePeriodic: 60
      EnableDNS: true
      DNSType: UseIP
```

- `NodeType: auto`：协议跟随面板 sort（0–7 上表），面板改协议服务端自动切换。写具体协议名则固定，不跟随。
- DNS：`DnsConfigPath` 指向 dns.json（示例在 Release 包 `config/`），节点内 `EnableDNS: true` + `DNSType: UseIP` 让出站走内置 DNS 解析；不写则用系统 DNS。
- 证书：面板 `custom_config.cert_config` 下发（推荐 `cert_mode: "dns"` 自动申请），覆盖本地 `CertConfig`。详见 [面板配置模版](docs/面板配置模版.md)。
- 面板隐藏/禁用节点：服务端跳过该节点、其余节点照常启动；重新启用后自动拉起（v1.0.5+）。禁用不是故障，不用删服务端条目。

## 关键行为

### SNI 白名单（allowed_sni）

TLS 面板节点默认开启，白名单 = 面板 `host`，不用填。握手阶段拒绝非白名单/空 SNI，不下发证书——挡 IP 段扫描，不挡知道域名的（SNI 明文，鉴权仍靠 UUID）。

| 写法 | 效果 |
|---|---|
| 不填 | 白名单 = `host` |
| `"allowed_sni": "cdn.example.com"` | 白名单 = 该域名（覆盖 host） |
| `"allowed_sni": "a.example.com,b.example.com"` | 多域名逗号分隔（数组写法兼容） |
| `"allowed_sni": "off"` | 关闭守卫 |

软失败原则：白名单填错、证书覆盖不了、非 TLS 节点填了——一律打日志降级，服务照常启动，最多该节点不通。CA 证书无法重签，白名单超出 SAN 时守卫自动关闭；自签证书内存重签 SAN 为白名单（文件不动，指纹变化，pinning 客户端注意）。

```bash
openssl s_client -connect <IP>:443 -servername wrong.example.com   # 应握手失败
openssl s_client -connect <IP>:443 -servername node.example.com    # 应成功
```

### Cloudflare 真实 IP

WS/grpc/httpupgrade/xhttp 节点过 CDN 时，面板加一行：

```json
{
  "trusted_x_forwarded_for": "cloudflare"
}
```

语义：信任 `CF-Connecting-IP` 头存在时，取 `X-Forwarded-For` 首地址为真实 IP（v4/v6 均可，端口记 0）。不配则在线 IP/设备限制看到的全是 CDN IP。注意这是“信任头”不是“信任源 IP 段”：直连客户端可伪造该头，影响仅限在线 IP 显示与设备计数，不影响 UUID 鉴权；要严格防伪造，在 Cloudflare Transform Rules 注入密钥头，把值改成该头名。

## 文档

| 文档 | 内容 |
|---|---|
| [面板配置模版](docs/面板配置模版.md) | 各协议 `custom_config` 模板、字段总表 |
| [面板与服务端配置对照](docs/面板与服务端配置对照.md) | 面板模板 ↔ 服务端 `config.yml` 对应关系 |
| [出站配置模版](docs/出站配置模版.md) | `custom_outbound.json` 各协议出站 |
| [目录文件说明](docs/目录文件说明.md) | `/etc/next-server/` 每个文件干什么 |

## 故障排查

| 症状 | 先查 |
|---|---|
| 节点不监听 | 面板是否隐藏/禁用（日志 `node unavailable`）；`ss -tlnp` 查端口占用 |
| `invalid user` | 面板后端是否下发 uuid（sort 2–6 须下发）；订阅密码应为用户 UUID |
| TLS 握手失败 | SNI 是否在白名单；证书域名与 `host` 是否一致；日志 `SNI guard` 行 |
| SS 连不上 | 节点 `method` 与订阅一致（按节点下发）；`2022-*` 加密不能用于普通 SS |
| 在线 IP 全是 CDN | 加 `trusted_x_forwarded_for` |
| Hy2/TUIC 不通 | UDP 放行；ALPN `h3`；证书有效 |
| 服务重启循环 | `journalctl -u next-server -n 50` 看 panic 首行 |

## 构建

```bash
go build -trimpath -ldflags='-s -w' -o next-server .
go vet ./... && go test ./...
```

## License

[GPL-3.0](./LICENSE)
