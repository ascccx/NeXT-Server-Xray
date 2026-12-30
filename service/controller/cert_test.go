package controller

import (
	"testing"

	"github.com/The-NeXT-Project/NeXT-Server/api"
	"github.com/The-NeXT-Project/NeXT-Server/common/mylego"
)

func TestEffectiveCertConfig(t *testing.T) {
	local := &Config{CertConfig: &mylego.CertConfig{
		CertMode: "file", CertFile: "/local.crt", KeyFile: "/local.key",
		RejectUnknownSni: true,
	}}
	// No panel cert_config: local config unchanged (legacy).
	if got := effectiveCertConfig(local, &api.NodeInfo{}); got != local.CertConfig {
		t.Fatalf("legacy must return local config, got %+v", got)
	}
	// Panel cert_config overrides, local RejectUnknownSni preserved.
	node := &api.NodeInfo{CertConfig: &api.PanelCertConfig{
		CertMode: "dns", CertDomain: "node.example.com",
		Provider: "cloudflare", Email: "a@example.com",
		DNSEnv: map[string]string{"CF_API_TOKEN": "x"},
	}}
	got := effectiveCertConfig(local, node)
	if got.CertMode != "dns" || got.Provider != "cloudflare" ||
		got.DNSEnv["CF_API_TOKEN"] != "x" || !got.RejectUnknownSni {
		t.Fatalf("panel override wrong: %+v", got)
	}
	// No local config at all (auto minimal config.yml).
	if got := effectiveCertConfig(&Config{}, node); got == nil || got.CertMode != "dns" {
		t.Fatalf("panel-only cert config wrong: %+v", got)
	}
	if got := effectiveCertConfig(&Config{}, &api.NodeInfo{}); got != nil {
		t.Fatalf("expected nil, got %+v", got)
	}
}

func TestPanelCertNoneDisablesBackendTLS(t *testing.T) {
	// Local config has a real cert, panel says none (nginx split):
	// security=tls must still build without backend TLS.
	cfg := &Config{
		ListenIP:   "127.0.0.1",
		CertConfig: &mylego.CertConfig{CertMode: "file", CertFile: "/nope.crt", KeyFile: "/nope.key"},
	}
	node := &api.NodeInfo{
		NodeType: "vmess", Port: 10001, TransportProtocol: "ws",
		Host: "node.example.com", Path: "/ws", EnableTLS: true, Security: "tls",
		CertConfig: &api.PanelCertConfig{CertMode: "none"},
	}
	stream, err := buildStreamSetting(cfg, node, "vmess")
	if err != nil {
		t.Fatal(err)
	}
	if stream.Security == "tls" || stream.TLSSettings != nil {
		t.Fatalf("panel cert_mode none must disable backend TLS: %+v", stream)
	}
	if _, err := InboundBuilder(cfg, node, "vmess_none"); err != nil {
		t.Fatalf("InboundBuilder: %v", err)
	}
}

func TestPanelCertFileOverridesLocal(t *testing.T) {
	certFile, keyFile := selfSignedFiles(t, "localhost", []string{"localhost"})
	// No local CertConfig; panel file paths must be used.
	cfg := &Config{ListenIP: "127.0.0.1"}
	node := &api.NodeInfo{
		NodeType: "trojan", Port: 10001, TransportProtocol: "tcp",
		Host: "node.example.com", EnableTLS: true, Security: "tls",
		CertConfig: &api.PanelCertConfig{
			CertMode: "file", CertDomain: "node.example.com",
			CertFile: certFile, KeyFile: keyFile,
		},
	}
	stream, err := buildStreamSetting(cfg, node, "trojan")
	if err != nil {
		t.Fatal(err)
	}
	if stream.Security != "tls" || stream.TLSSettings == nil ||
		!stream.TLSSettings.RejectUnknownSNI {
		t.Fatalf("panel file cert must enable TLS with SNI guard: %+v", stream.TLSSettings)
	}
	if _, err := InboundBuilder(cfg, node, "trojan_panel_cert"); err != nil {
		t.Fatalf("InboundBuilder: %v", err)
	}
	// Without panel cert_config and without local config, TLS
	// nodes still error clearly (legacy behavior).
	legacy := &api.NodeInfo{
		NodeType: "trojan", Port: 10002, TransportProtocol: "tcp",
		Host: "node.example.com", EnableTLS: true, Security: "tls",
	}
	if _, err := buildStreamSetting(cfg, legacy, "trojan"); err == nil {
		t.Fatal("expected error when no cert config anywhere")
	}
}
