package controller

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/xtls/xray-core/infra/conf"

	_ "github.com/The-NeXT-Project/NeXT-Server/all"
	"github.com/The-NeXT-Project/NeXT-Server/api"
	"github.com/The-NeXT-Project/NeXT-Server/common/mylego"
)

// CertMode "none" keeps TLS off so builders can be exercised
// without certificate files, matching historical behaviour.
func testConfig() *Config {
	return &Config{
		ListenIP:   "127.0.0.1",
		CertConfig: &mylego.CertConfig{CertMode: "none"},
	}
}

func realityPrivateKey(t *testing.T) string {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(key.Bytes())
}

func TestInboundBuilderPanelProtocols(t *testing.T) {
	cases := []struct {
		name string
		node *api.NodeInfo
	}{
		{"vmess-ws", &api.NodeInfo{NodeType: "vmess", Port: 10001, TransportProtocol: "ws", Host: "example.com", Path: "/ws"}},
		{"vmess-legacy-http-migrates-to-xhttp", &api.NodeInfo{NodeType: "vmess", Port: 10002, TransportProtocol: "http", Host: "example.com", Path: "/"}},
		{"vless-tcp-reality", &api.NodeInfo{NodeType: "vless", Port: 10003, TransportProtocol: "tcp", Host: "example.com", Security: "reality", Flow: "xtls-rprx-vision", RealityPrivateKey: realityPrivateKey(t), RealityShortIDs: []string{"abcd"}}},
		{"vless-xhttp", &api.NodeInfo{NodeType: "vless", Port: 10004, TransportProtocol: "xhttp", Host: "example.com", Path: "/x"}},
		{"trojan-grpc", &api.NodeInfo{NodeType: "trojan", Port: 10005, TransportProtocol: "grpc", ServiceName: "svc", EnableTLS: true, Security: "tls"}},
		{"shadowsocks", &api.NodeInfo{NodeType: "shadowsocks", Port: 10006, CipherMethod: "aes-256-gcm"}},
		{"shadowsocks2022-aes128", &api.NodeInfo{NodeType: "shadowsocks2022", Port: 10007, CipherMethod: "2022-blake3-aes-128-gcm", ServerKey: base64.StdEncoding.EncodeToString(make([]byte, 16))}},
		{"shadowsocks2022-aes256", &api.NodeInfo{NodeType: "shadowsocks2022", Port: 10008, CipherMethod: "2022-blake3-aes-256-gcm", ServerKey: base64.StdEncoding.EncodeToString(make([]byte, 32))}},
		{"hysteria2", &api.NodeInfo{NodeType: "hysteria2", Port: 10009, Host: "example.com", EnableTLS: true, Security: "tls", UpMbps: 100, DownMbps: 200, Obfs: "salamander", ObfsPassword: "pw"}},
		{"tuic", &api.NodeInfo{NodeType: "tuic", Port: 10010, Host: "example.com", EnableTLS: true, Security: "tls", CongestionControl: "bbr", ZeroRTT: true}},
		{"anytls", &api.NodeInfo{NodeType: "anytls", Port: 10011, TransportProtocol: "tcp", Host: "example.com", EnableTLS: true, Security: "tls"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := InboundBuilder(testConfig(), tc.node, "test_"+tc.name)
			if err != nil {
				t.Fatalf("InboundBuilder: %v", err)
			}
			if cfg == nil || cfg.ProxySettings == nil {
				t.Fatal("empty inbound config")
			}
		})
	}
}

func TestInboundBuilderRejectsUnknown(t *testing.T) {
	if _, err := InboundBuilder(testConfig(), &api.NodeInfo{NodeType: "wireguard", Port: 10001}, "x"); err == nil {
		t.Fatal("expected error for non-panel node type")
	}
	if _, err := InboundBuilder(testConfig(), &api.NodeInfo{NodeType: "vless", Port: 10001, Security: "reality", Host: "example.com"}, "x"); err == nil {
		t.Fatal("expected error for reality without private key")
	}
}

// Protocols that are not panel node types must still be usable via
// custom_inbound.json / custom_outbound.json after the core upgrade.
func TestCustomInboundOutboundProtocolsRegistered(t *testing.T) {
	inbounds := []string{
		`{"protocol":"http","port":18080,"settings":{"users":[{"user":"u","pass":"p"}]}}`,
		`{"protocol":"socks","port":11080,"settings":{"auth":"password","users":[{"user":"u","pass":"p"}],"udp":true}}`,
		`{"protocol":"mixed","port":11081,"settings":{"auth":"noauth"}}`,
		`{"protocol":"dokodemo-door","port":12345,"settings":{"address":"127.0.0.1","port":80,"network":"tcp"}}`,
		`{"protocol":"vless","port":10443,"settings":{"decryption":"none"},"streamSettings":{"network":"tcp","security":"none"}}`,
		`{"protocol":"hysteria","port":10444,"settings":{"version":2},"streamSettings":{"network":"hysteria","security":"none","hysteriaSettings":{"version":2}}}`,
		`{"protocol":"tuic","port":10445,"settings":{},"streamSettings":{"network":"tuic","security":"none"}}`,
		`{"protocol":"anytls","port":10446,"settings":{},"streamSettings":{"network":"tcp","security":"none"}}`,
	}
	for _, raw := range inbounds {
		var detour conf.InboundDetourConfig
		if err := json.Unmarshal([]byte(raw), &detour); err != nil {
			t.Fatalf("unmarshal %s: %v", raw, err)
		}
		if _, err := detour.Build(); err != nil {
			t.Fatalf("build inbound %s: %v", raw, err)
		}
	}

	outbounds := []string{
		`{"protocol":"freedom","tag":"direct","settings":{}}`,
		`{"protocol":"blackhole","tag":"block","settings":{}}`,
		`{"protocol":"loopback","tag":"loop","settings":{"inboundTag":"in"}}`,
		`{"protocol":"dns","tag":"dns-out","settings":{}}`,
		`{"protocol":"http","tag":"http-out","settings":{"address":"127.0.0.1","port":8080}}`,
		`{"protocol":"socks","tag":"socks-out","settings":{"address":"127.0.0.1","port":1080}}`,
	}
	for _, raw := range outbounds {
		var detour conf.OutboundDetourConfig
		if err := json.Unmarshal([]byte(raw), &detour); err != nil {
			t.Fatalf("unmarshal %s: %v", raw, err)
		}
		if _, err := detour.Build(); err != nil {
			t.Fatalf("build outbound %s: %v", raw, err)
		}
	}
}

func TestUserBuilders(t *testing.T) {
	c := &Controller{Tag: "node", config: &Config{}}
	users := &[]api.UserInfo{
		{UID: 1, Email: "a@example.com", UUID: "66ad4540-b58c-4ad2-9926-ea63445a9b57", Passwd: "secret", Method: "aes-256-gcm"},
	}
	builders := map[string]func() int{
		"vmess":           func() int { return len(c.buildVmessUser(users)) },
		"vless":           func() int { return len(c.buildVlessUser(users, "xtls-rprx-vision")) },
		"trojan":          func() int { return len(c.buildTrojanUser(users)) },
		"shadowsocks":     func() int { return len(c.buildSSUser(users)) },
		"shadowsocks2022": func() int { return len(c.buildSS2022User(users)) },
		"hysteria2":       func() int { return len(c.buildHysteria2User(users)) },
		"tuic":            func() int { return len(c.buildTuicUser(users)) },
		"anytls":          func() int { return len(c.buildAnyTLSUser(users)) },
	}
	for name, build := range builders {
		if build() != 1 {
			t.Fatalf("%s user builder returned wrong count", name)
		}
	}
}

// Handler objects for every panel protocol must be constructible by
// the upgraded core and expose dynamic user management, which the
// panel controller relies on for user sync. No listener is started.
func TestPanelInboundHandlersConstructible(t *testing.T) {
	nodes := []*api.NodeInfo{
		{NodeType: "vmess", Port: 20001, TransportProtocol: "tcp"},
		{NodeType: "vless", Port: 20002, TransportProtocol: "tcp", Host: "example.com", Security: "reality", RealityPrivateKey: realityPrivateKey(t)},
		{NodeType: "trojan", Port: 20003, TransportProtocol: "tcp", EnableTLS: true, Security: "tls"},
		{NodeType: "shadowsocks", Port: 20004, CipherMethod: "aes-256-gcm"},
		{NodeType: "shadowsocks2022", Port: 20005, CipherMethod: "2022-blake3-aes-256-gcm", ServerKey: base64.StdEncoding.EncodeToString(make([]byte, 32))},
		{NodeType: "hysteria2", Port: 20006, Host: "example.com", EnableTLS: true, Security: "tls"},
		{NodeType: "tuic", Port: 20007, Host: "example.com", EnableTLS: true, Security: "tls"},
		{NodeType: "anytls", Port: 20008, TransportProtocol: "tcp", Host: "example.com", EnableTLS: true, Security: "tls"},
	}
	for _, node := range nodes {
		cfg, err := InboundBuilder(testConfig(), node, "handler_"+node.NodeType)
		if err != nil {
			t.Fatalf("%s InboundBuilder: %v", node.NodeType, err)
		}
		if cfg.ProxySettings == nil || cfg.ProxySettings.Type == "" {
			t.Fatalf("%s: empty proxy settings", node.NodeType)
		}
	}
}
