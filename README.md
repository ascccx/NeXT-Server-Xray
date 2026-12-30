# NeXT-Server

Next generation proxy server.

## Install

```bash
bash <(curl -Ls https://raw.githubusercontent.com/ascccx/NeXT-Server-Xray/main/next-server.sh)
```

The script installs the latest release (amd64/arm64 auto-detected),
creates the systemd service, and provides a menu for service control,
node config generation, certificates, routing and DNS unlock rules.
After install, run `n` to open the menu again.

Panel `custom_config` templates: [docs/面板配置模版.md](docs/面板配置模版.md).
Outbound templates: [docs/出站配置模版.md](docs/出站配置模版.md).
Directory guide: [docs/目录文件说明.md](docs/目录文件说明.md).

## Core

The proxy core is [wyx2685's xray-core fork](https://github.com/wyx2685/Xray-core),
pinned in `go.mod` via `replace` (the same pinning style as
[wyx2685/v2node](https://github.com/wyx2685/v2node)):

- `github.com/xtls/xray-core v1.261031.0` =>
  `github.com/wyx2685/xray-core v0.0.0-20261210053515-8b958a12d3cb`
  (commit `8b958a12d3cbd4c7560c6e4bf1b352a9a82ecc7d`)
- `github.com/xtls/reality` =>
  `github.com/wyx2685/REALITY v0.0.0-20261102081311-25ea3c0fa255`
  (commit `25ea3c0fa2550b72ee2ba20fd8d70c9a6789b274`)

Building requires Go 1.27.3 or newer.

## Protocols

All protocols shipped by the fork are registered (`all/all.go`):
anytls, dns, dokodemo-door, freedom, http, hysteria (Hysteria2),
loopback, masque, shadowsocks, shadowsocks-2022, socks/mixed,
trojan, tuic, tun, vless, vmess and wireguard, with tcp/raw,
websocket, httpupgrade, xhttp/splithttp, grpc, mkcp, hysteria,
tuic, masque and xdrive transports and tls/reality security.
Non-panel protocols are available through `custom_inbound.json` /
`custom_outbound.json` as before.

## Panel compatibility

SSPanel (`sspanel-old`) integration is unchanged for existing
nodes: the same API endpoints, `config.yml` fields and node types
`vmess`, `trojan`, `shadowsocks` and `shadowsocks2022` keep
working with unchanged panel configs.

New panel node types, using the existing `custom_config` fields
plus optional additions (see `release/config/config.yml.example`):

- `vless` — network/security/host/path/servicename as vmess;
  optional `flow`, `decryption`, and `security: "reality"` with
  `reality_private_key` / `reality_dest` / `reality_server_names`
  / `reality_short_ids`.
- `hysteria2` (alias `hy2`) — TLS via the existing CertConfig,
  user auth is the panel UUID; optional `up_mbps`, `down_mbps`,
  `obfs`, `obfs_password`.
- `tuic` — TLS via CertConfig, user UUID/password are the panel
  UUID; optional `congestion_control`, `zero_rtt`.
- `anytls` — TLS by default, user password is the panel UUID;
  optional `network`, `padding_scheme`.
Notes on the core upgrade:

- Legacy `http`/`h2`/`h3`/`quic` transports were removed from
  xray-core; panel nodes using them are migrated to xhttp
  automatically and clients must be updated to xhttp as well.
- Shadowsocks `none`/`plain` ciphers were removed from the core.
- The `blackhole` outbound name is still accepted in custom
  outbound configs.

## License

[GPL-3.0](./LICENSE)

## Strict SNI guard (TLS panel nodes)

One question: where does the whitelist come from? Three cases,
pick one:

- **No guard** (default): set nothing. Historical behaviour,
  self-signed certs work as before.
- **Whitelist = your list**: panel `custom_config`
  `"allowed_sni": ["node.example.com", "*.example.com"]`.
  Non-empty turns the guard ON, accepting only those SNI names.
  This is the only panel SNI field, and it wins over the local
  switch below.
- **Whitelist = certificate CN/SAN**: local
  `CertConfig.RejectUnknownSni: true` in `config.yml` (default
  off), with no panel `allowed_sni`. Suits CA certs whose SAN
  already matches the node domain.

When the guard is on, empty SNI is rejected. It applies to TLS
nodes only (vmess/vless/trojan/hysteria2/tuic/anytls), not
REALITY; `allowed_sni` on a non-TLS node is a startup error.

Self-signed certificates: the guard checks SNI against the cert
CN/SAN, not the issuer, so a self-signed cert whose SAN matches
the client SNI works (clients still skip verification or pin).
If the SAN does not cover `allowed_sni` — or is wider than the
whitelist — the server re-issues the self-signed cert in memory
with SAN set to exactly `allowed_sni`, signed with the existing
key and validity window; cert/key files are not modified, but
the served fingerprint differs from the file, so pinning clients
must pin the new fingerprint or skip verification. For CA-issued
certs, `allowed_sni` names not covered by the SAN are a startup
error, and a whitelist narrower than the SAN cannot be narrowed
(other SAN names are still accepted, a stock Xray limitation).

Example panel `custom_config` fragment:

```json
{"offset_port_node": "443", "host": "node.example.com",
 "allowed_sni": ["node.example.com"]}
```
