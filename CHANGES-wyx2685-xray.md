# 变更记录

自 0.3.20 起的内核升级与功能变更。事实记录，倒序追加见文末各节。

## 内核锁定版本

- `github.com/xtls/xray-core v1.261031.0` =>
  `github.com/wyx2685/xray-core v0.0.0-20261210053515-8b958a12d3cb`
  (commit `8b958a12d3cbd4c7560c6e4bf1b352a9a82ecc7d`, fork HEAD at
  implementation time; same pin as wyx2685/v2node)
- `github.com/xtls/reality` =>
  `github.com/wyx2685/REALITY v0.0.0-20261102081311-25ea3c0fa255`
  (commit `25ea3c0fa2550b72ee2ba20fd8d70c9a6789b274`)
- Previously: official `github.com/xtls/xray-core v1.8.24`.
- Go directive bumped 1.26.2 -> 1.27.3 (fork requires go 1.27);
  release workflow updated to Go 1.27; `godebug multipathtcp=0`
  added, matching v2node.

## 协议注册（all/all.go）

Mirrors the fork's `main/distro/all`, plus hysteria,
shadowsocks_2022 and tun which the fork ships but its distro list
omits. NeXT's own dispatcher is kept instead of `app/dispatcher`.

Inbound/outbound proxies: anytls, dns, dokodemo-door, freedom,
http, hysteria (Hysteria2), loopback, masque, shadowsocks,
shadowsocks-2022, socks/mixed, trojan, tuic, tun, vless, vmess,
wireguard. Outbound `blackhole`/`block` config name still works
(the proxy package was removed upstream; infra/conf maps it).

Transports: tcp/raw, websocket, httpupgrade, xhttp/splithttp,
grpc, mkcp, hysteria, tuic, masque, xdrive, udp; security tls and
reality. Removed legacy transports (http/h2/h3, quic,
domainsocket, old header types) and the reverse app no longer
exist in the fork.

## 面板兼容性

Unchanged: API endpoints, `config.yml` fields, and node types
`vmess`, `trojan`, `shadowsocks`, `shadowsocks2022` with existing
`custom_config` (offset_port_node/network/security/host/path/
method/server_key/servicename/header). Traffic, online-IP, rule
and illegal-report flows are untouched.

Per-protocol upgrade status:

- VMess: fork inbound/user APIs; transports tcp/ws/grpc/
  httpupgrade/xhttp/mkcp; security none/tls/reality. Legacy
  http/h2/quic panel transports auto-migrate to xhttp (logged);
  clients must switch to xhttp.
- VLESS (new panel type): same custom_config as vmess, user UUID,
  optional `flow` (e.g. xtls-rprx-vision), `decryption`, and
  `security:"reality"` with optional `reality_private_key`
  (required for reality), `reality_dest`, `reality_server_names`,
  `reality_short_ids`, `reality_xver`, `reality_mldsa65_seed`.
- Trojan: fork APIs; TLS by default as before, reality/none when
  panel security says so; user password = panel UUID (fallback
  panel passwd).
- Shadowsocks: placeholder seed user (new core requires >=1 user
  at build), per-account IV check (DisableIVCheck preserved),
  xchacha20-poly1305 added, `none`/`plain` ciphers removed by core.
- Shadowsocks2022: `shadowsocks_2022.Account{Key}` user API,
  placeholder PSK length fixed per cipher (16B aes-128 / 32B
  otherwise), default cipher 2022-blake3-aes-256-gcm if panel
  omits method.
- Hysteria2 (new panel type, alias `hy2`/`hysteria`): TLS via
  existing CertConfig (ALPN h3), user auth = panel UUID; optional
  `up_mbps`/`down_mbps` (brutal), `obfs`/`obfs_password`
  (salamander finalmask).
- TUIC (new panel type): TLS via CertConfig (ALPN h3), user
  UUID/password = panel UUID; optional `congestion_control`,
  `zero_rtt`.
- AnyTLS (new panel type): TLS by default via CertConfig (or
  reality), user password = panel UUID; optional `network`,
  `padding_scheme`.
- HTTP / SOCKS / mixed / dokodemo-door / wireguard / masque / tun
  / loopback / dns / freedom / blackhole: upgraded to fork
  versions and usable via custom_inbound.json /
  custom_outbound.json. They are not panel node types: HTTP/SOCKS
  in the core have static account maps with no dynamic user
  manager or per-user traffic stats, so panel user sync cannot
  map onto them without recreating inbounds; wireguard/masque/tun
  need key/interface material the panel does not provide.

Dispatcher adaptation to fork APIs: stats manager method,
DomainMatcher/IP sniffing exclusions, QUIC sniffing enabled,
HTTP sniffing context argument, removed dns.HostsLookup hook
(hosts mapping is inside the core DNS client now). Limiter,
device limit, audit rules and per-user traffic counters preserved.

## 变更文件

- go.mod, go.sum (core/reality replaces, Go 1.27.3)
- all/all.go (full protocol/transport registration)
- api/model.go (node type constants/normalization, NodeInfo fields)
- api/sspanel/model.go (optional custom_config fields)
- api/sspanel/sspanel.go (parse new node types, legacy identical)
- service/controller/inbound.go (all panel protocol builders,
  transports, TLS/REALITY, legacy transport migration)
- service/controller/user.go (all panel user account builders)
- service/controller/controller.go (user dispatch for new types)
- app/mydispatcher/{default,sniffer,fakednssniffer}.go (fork APIs)
- release/config/config.yml.example, README.md (docs)
- .github/workflows/release.yml (Go 1.27)
- New tests: api/sspanel/sspanel_test.go,
  service/controller/inbound_test.go

## 验证

- `gofmt -w .` clean
- `go mod tidy` OK
- `go vet ./...` OK
- `go test ./...` OK (new tests: legacy + new panel parsing,
  inbound builders for vmess/vless/trojan/ss/ss2022/hysteria2/
  tuic/anytls incl. REALITY and legacy-http->xhttp migration,
  custom inbound/outbound protocol registration, user builders)
- `go build ./...` OK; binary built and `version`/`--help` run OK
  (109 MB binary, not included in the source package)

## 已知限制

- No live panel test (no panel credentials): compatibility is
  verified at config/unit level only.
- Server was not installed or run; no listener was started.
- Hysteria2/TUIC/AnyTLS/Trojan TLS nodes need a working
  CertConfig (CertMode none disables TLS, as before, and those
  protocols will not be usable by real clients without TLS).
- Clients on removed transports/ciphers (http/h2/quic transport,
  ss none/plain) must be updated.

## Update: strict SNI guard (panel allowed_sni whitelist)

Panel `custom_config` has one SNI field: `allowed_sni`.
Final semantics — where does the whitelist come from:

- `allowed_sni` (list of hostnames / `*.example.com` wildcards)
  non-empty: guard ON, whitelist = those names, wins over the
  local switch below.
- `allowed_sni` empty + local `CertConfig.RejectUnknownSni: true`
  (config.yml, default off): guard ON, cert CN/SAN is the
  implicit whitelist.
- Neither: guard off, historical behaviour. Guard on rejects
  empty SNI. TLS panel nodes only (vmess/vless/trojan/hysteria2/
  tuic/anytls), not REALITY; `allowed_sni` on a non-TLS node is
  a startup error.

Enforcement: stock Xray matches SNI against leaf CN/SAN.
CA-issued cert covering every allowed name is used as-is (other
SAN names still pass — stock limitation, narrower whitelist
cannot narrow a CA cert); CA cert missing allowed names is a
startup error naming them. Self-signed cert (subject == issuer,
own signature verifies) is re-issued in memory with SAN exactly
= `allowed_sni`, same key and validity window, served inline;
cert/key files untouched, but the fingerprint changes, so
pinning clients must re-pin or skip verification. This covers
the usual self-signed setup where SAN != node domain.

Files: api/sni.go (new, whitelist validation/normalization),
api/model.go, api/sspanel/{model,sspanel}.go,
service/controller/inbound.go, service/controller/sni_guard.go
(new), tests api/sspanel/sspanel_test.go +
service/controller/sni_guard_test.go (self-signed
re-issue/narrowing, CA covered/uncovered, invalid entries,
non-TLS rejection), release/config/config.yml.example,
README.md.

Verification: gofmt, `go vet ./...`, `go test ./...`,
`go build ./...` all pass in the isolated workspace. Server not
installed or run; no live panel test.

## Deployment fix (2026-12-30)

- `app/mydispatcher`: FakeDNS is now an optional feature
  (`core.OptionalFeatures`, as upstream), instead of a required one.
  Requiring it left a pending resolution and `core.New` failed with
  "not all dependencies are resolved" when no FakeDNS app is configured.
  Regression test: `panel/panel_test.go` (`TestLoadCoreCreatesInstance`).
- Migration note: the fork kernel removed the SOCKS/HTTP/Shadowsocks/
  Trojan outbound `settings.servers` nested format; use flat `settings`
  (`address`, `port`, `user`, `pass`, ... directly in `settings`).

## Panel string-list fields (2026-12-31)

- `allowed_sni` (and `alpn`, `reality_server_names`,
  `reality_short_ids`, `padding_scheme`) now accept either an array
  (`["cdn.example.com"]`) or a plain string like `host`
  (`"cdn.example.com"`, comma/semicolon separated for several).
  The string form previously failed to unmarshal and panicked the node.

## Default SNI whitelist = node domain (2026-12-31)

- TLS panel nodes now enable the SNI guard by default with the
  whitelist taken from the panel `host`; `allowed_sni` no longer
  needs to be filled in. Set `"allowed_sni": "off"` to disable, or
  a name/list to override. If a CA certificate cannot cover the
  host, the default guard logs a warning and the node serves
  without it instead of failing.

## SNI guard never crashes the service (2026-12-31)

- If the certificate cannot cover the whitelist (default host or
  hand-filled `allowed_sni`), that node now logs a warning and
  serves without the guard instead of failing inbound build, which
  previously panicked the whole service at startup. Whitelisting
  only one of several domains therefore cannot stop the service;
  clients using the other SNI on that node are rejected at
  handshake unless both names are listed (`"a.com,b.com"`).
- Same for every whitelist problem: malformed entries, whitelist
  on a non-TLS node, or CertMode none now only log a warning and
  disable/ignore the guard for that node. Whatever allowed_sni
  contains, the service starts; at most that node's clients are
  rejected at handshake.

## Deprecated config fields migrated (2026-12-31)

Audited against the fork's deprecation warnings and Xray docs:
- Freedom outbound: strategy now generated as
  `streamSettings.sockopt.domainStrategy`; legacy
  `settings.domainStrategy`/`targetStrategy` no longer emitted.
- WebSocket inbound: host now uses the independent `host` field
  instead of `headers.Host`.
- Example `custom_outbound.json`: IPv6 freedom uses sockopt;
  `blackhole` block outbound replaced by freedom with a blocking
  `firewall` rule.
- Remaining warnings are non-removal protocol notices (VMess /
  Trojan / Shadowsocks / gRPC / WebSocket / HTTPUpgrade), which
  are panel protocol choices, not config fields.

## trusted_x_forwarded_for panel field (2026-12-31)

- Panel `custom_config` accepts
  `"trusted_x_forwarded_for": "cloudflare"` (expands to the
  `CF-Connecting-IP` header name) or a comma separated list of
  trusted header names, wired to
  `streamSettings.sockopt.trustedXForwardedFor`: in this core the
  list holds header names, and when one is present the first
  X-Forwarded-For address becomes the client IP, so nodes behind
  a CDN report the real client IP instead of the CDN edge IP.
  Invalid entries warn and are skipped.

## Panel-issued protocol and certificate config

- `NodeType: auto` (or omitted) in config.yml resolves the
  protocol from the panel node sort on every sync:
  0=shadowsocks, 1=shadowsocks2022, 2=trojan, 3=vmess, 4=vless,
  5=anytls, 6=hysteria2, 7=tuic. A concrete local NodeType still
  wins (legacy deployments unchanged); unknown sort in auto mode
  fails with a clear error. Node tag, logs, user sync and traffic
  reporting all use the resolved type, and changing the protocol
  in the panel rebuilds the node without touching config.yml.
- Panel `custom_config.cert_config` (`cert_mode`
  none/file/dns/http, `cert_domain`, `cert_file`, `key_file`,
  `provider`, `email`, `dns_env`) overrides the local CertConfig
  when present, including lego issuance and cert-monitor renewal
  for dns/http. `cert_mode: "none"` keeps backend TLS off even
  when security=tls (nginx/CDN terminating TLS). Without
  cert_config, local CertConfig behavior is unchanged; the SNI
  guard (whitelist defaults to host, self-signed re-issue, soft
  failure) works the same with panel-issued certificates.
- Minimal node entry is now just ApiHost/ApiKey/NodeID with
  `NodeType: auto` and no CertConfig.

## Disabled/hidden panel node no longer crashes the service

- A node hidden/disabled in the panel (or deleted / out of bandwidth)
  at startup previously made `Panel Start failed: node not enabled`
  panic and restart-loop the whole service, taking every other node
  down with it.
- Now such a node logs a warning, skips inbound creation, and keeps
  its node/user/cert monitors running; other nodes start normally.
  When the panel re-enables it, the monitor brings it up fully
  (inbound, users, limiter, rules) without a restart. Disabling a
  running node takes only that node offline; re-enabling restores it.
- Real errors (network, bad config) still fail startup as before.

- SS cipher: node method wins over per-user method (server + subscription agree).

## 面板下发出站 DNS（v1.0.7）

- 面板 `custom_config.enable_dns` / `dns_type` 分别覆盖本地
  `ControllerConfig.EnableDNS` / `DNSType`，最小 config.yml 两者
  都不用写。`enable_dns` 接受 true/false、1/0、"1"/"0"，显式
  false 可关掉本地已启用的 DNS。`dns_type` 接受
  AsIs/UseIP/UseIPv4/UseIPv6（大小写不敏感），非法值警告并忽略
  （可用性优先）。只开启不填类型默认 UseIP。面板改任一值，
  下次同步自动重建节点出站。

## 隐藏节点重新打开恢复用户（v1.0.8）

- 修复：面板隐藏节点再打开，入站可能零用户运行（SS 报
  "failed to match an user"），重启才通。隐藏期间用户列表 ETag
  不变，重新打开拿到 304 后 bring-up 半完成。隐藏/打开转换时
  现在清 ETag 强制全量拉取节点与用户；错误响应（节点隐藏）的
  ETag 不再缓存；bring-up 失败干净回滚，下次同步重试。

## v1.0.9：真实 IP 优先取 CF-Connecting-IP

- 套 CDN 经中转（优选 IP）时 XFF 第一个是中转机 IP，在线 IP 显示中转地址（v6 明显）。
  `trusted_x_forwarded_for: "cloudflare"` 时优先取 CF-Connecting-IP 的合法值，
  非法/缺失回退原 XFF 逻辑；直连节点不受影响。
- 内核 fork 本地副本放 `third_party/xray-core`（同 pin，commit 8b958a12），
  唯一差异是 `common/protocol/http/headers.go` 一段补丁；同步方式见 `third_party/README.md`。

## v1.0.9

- CDN 节点真实 IP 优先取 `CF-Connecting-IP`：经中转（优选 IP）时
  X-Forwarded-For 第一个地址是中转机 IP，面板在线 IP 显示错误。
  内核补丁在 fork `ascccx/xray-core`（基于 wyx2685 fork pin commit），
  go.mod replace 指向该 fork。仅配了 `trusted_x_forwarded_for`
  的节点受影响，直连节点不变。

## v1.0.10：回退 CF-Connecting-IP 优先

- v1.0.9 改错了。实测中转链请求头：`X-Forwarded-For` 为
  「真实客户端 IP, 中转 IP」，`CF-Connecting-IP` 为中转 IP
  （连 Cloudflare 的是中转机）。取 XFF 第一个才对，优先取
  CF-Connecting-IP 的值反而显示中转地址。
- fork `ascccx/xray-core` 的 `common/protocol/http/headers.go`
  还原为上游 pin 原版；`CF-Connecting-IP` 只作受信任标记，
  不取其值。go.mod replace 指向 fork 回退 commit。
  直连节点不受影响。

## v1.0.11：修复流量漏算

- 用户流量计数器按「节点 Tag + 用户」记账，周期上报只遍历当前用户列表与
  当前 Tag。面板删除用户、隐藏/禁用节点（teardown 清空用户列表）、改协议/
  端口（Tag 变化，旧计数器成孤儿）时，未上报流量此前直接丢失；三处现在
  先 flush（上报并扣减）再继续。flush 失败只记日志、不阻塞删除/隐藏/重建，
  计数器保留原值（与原上报失败不清零语义一致）。
- 上报成功后的清零改为扣减已上报量（`Add(-amount)`）替代 `Set(0)`，
  读数与面板接受上报之间新增的流量保留到下次上报，不再被抹掉。
