package sspanel

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestParseAutoNodeTypeFromSort(t *testing.T) {
	want := map[int]string{
		0: "shadowsocks", 1: "shadowsocks2022", 2: "trojan",
		3: "vmess", 4: "vless", 5: "anytls", 6: "hysteria2", 7: "tuic",
	}
	for _, local := range []string{"auto", "", "AUTO"} {
		for sort, nodeType := range want {
			c := &APIClient{NodeID: 1, NodeType: local, configuredNodeType: local, configuredSet: true}
			info, err := c.ParseSSPanelNodeInfo(&NodeInfoResponse{
				Sort:         sort,
				CustomConfig: json.RawMessage(`{"offset_port_node":"10001","host":"node.example.com","method":"aes-256-gcm"}`),
			})
			if err != nil {
				t.Fatalf("local=%q sort=%d: %v", local, sort, err)
			}
			if info.NodeType != nodeType {
				t.Fatalf("local=%q sort=%d: got %s want %s", local, sort, info.NodeType, nodeType)
			}
			if c.Describe().NodeType != nodeType {
				t.Fatalf("Describe must report resolved type, got %s", c.Describe().NodeType)
			}
		}
	}
	// Auto keeps following panel sort changes after first resolve.
	c := &APIClient{NodeID: 1, NodeType: "auto", configuredNodeType: "auto", configuredSet: true}
	for sort, nodeType := range map[int]string{2: "trojan", 4: "vless"} {
		info, err := c.ParseSSPanelNodeInfo(&NodeInfoResponse{
			Sort:         sort,
			CustomConfig: json.RawMessage(`{"offset_port_node":"10001","host":"node.example.com"}`),
		})
		if err != nil || info.NodeType != nodeType {
			t.Fatalf("sort change to %d: info=%+v err=%v", sort, info, err)
		}
	}
}

func TestParseAutoUnknownSort(t *testing.T) {
	c := &APIClient{NodeID: 1, NodeType: "auto", configuredNodeType: "auto", configuredSet: true}
	_, err := c.ParseSSPanelNodeInfo(&NodeInfoResponse{
		Sort:         99,
		CustomConfig: json.RawMessage(`{"offset_port_node":"10001"}`),
	})
	if err == nil || !strings.Contains(err.Error(), "sort 99") {
		t.Fatalf("expected clear unknown-sort error, got %v", err)
	}
}

func TestParseLocalNodeTypeWinsOverSort(t *testing.T) {
	c := &APIClient{NodeID: 1, NodeType: "trojan", configuredNodeType: "trojan", configuredSet: true}
	info, err := c.ParseSSPanelNodeInfo(&NodeInfoResponse{
		Sort:         4, // vless on panel, local trojan must win
		CustomConfig: json.RawMessage(`{"offset_port_node":"10001","host":"node.example.com"}`),
	})
	if err != nil || info.NodeType != "trojan" {
		t.Fatalf("local NodeType must win: info=%+v err=%v", info, err)
	}
}

func TestParsePanelCertConfig(t *testing.T) {
	info := parseNode(t, "trojan", `{"offset_port_node":"10001","host":"node.example.com","cert_config":{"cert_mode":"file","cert_domain":"node.example.com","cert_file":"/etc/next-server/cert/a.crt","key_file":"/etc/next-server/cert/a.key"}}`)
	if info.CertConfig == nil || info.CertConfig.CertMode != "file" ||
		info.CertConfig.CertFile != "/etc/next-server/cert/a.crt" ||
		info.CertConfig.KeyFile != "/etc/next-server/cert/a.key" {
		t.Fatalf("cert_config parsed wrong: %+v", info.CertConfig)
	}
	dns := parseNode(t, "trojan", `{"offset_port_node":"10001","host":"node.example.com","cert_config":{"cert_mode":"dns","cert_domain":"node.example.com","provider":"cloudflare","email":"a@example.com","dns_env":{"CF_API_TOKEN":"x"}}}`)
	if dns.CertConfig == nil || dns.CertConfig.Provider != "cloudflare" || dns.CertConfig.DNSEnv["CF_API_TOKEN"] != "x" {
		t.Fatalf("dns cert_config parsed wrong: %+v", dns.CertConfig)
	}
	none := parseNode(t, "trojan", `{"offset_port_node":"10001","host":"node.example.com","cert_config":{"cert_mode":"none"}}`)
	if none.CertConfig == nil || none.CertConfig.CertMode != "none" {
		t.Fatalf("none cert_config parsed wrong: %+v", none.CertConfig)
	}
	legacy := parseNode(t, "trojan", `{"offset_port_node":"10001","host":"node.example.com"}`)
	if legacy.CertConfig != nil {
		t.Fatalf("legacy panel must leave CertConfig nil: %+v", legacy.CertConfig)
	}
}

func TestParsePanelDNS(t *testing.T) {
	info := parseNode(t, "trojan", `{"offset_port_node":"10001","host":"node.example.com","enable_dns":true,"dns_type":"UseIP"}`)
	if info.EnableDNS == nil || !*info.EnableDNS || info.DNSType != "UseIP" {
		t.Fatalf("panel dns parsed wrong: enable=%v type=%q", info.EnableDNS, info.DNSType)
	}
	for _, raw := range []string{`1`, `"1"`} {
		info = parseNode(t, "trojan", `{"offset_port_node":"10001","host":"node.example.com","enable_dns":`+raw+`,"dns_type":"useipv4"}`)
		if info.EnableDNS == nil || !*info.EnableDNS || info.DNSType != "UseIPv4" {
			t.Fatalf("enable_dns=%s parsed wrong: enable=%v type=%q", raw, info.EnableDNS, info.DNSType)
		}
	}
	for _, raw := range []string{`false`, `0`, `"0"`} {
		info = parseNode(t, "trojan", `{"offset_port_node":"10001","host":"node.example.com","enable_dns":`+raw+`}`)
		if info.EnableDNS == nil || *info.EnableDNS {
			t.Fatalf("enable_dns=%s must be explicit false: %v", raw, info.EnableDNS)
		}
	}
	legacy := parseNode(t, "trojan", `{"offset_port_node":"10001","host":"node.example.com"}`)
	if legacy.EnableDNS != nil || legacy.DNSType != "" {
		t.Fatalf("legacy panel must leave dns unset: enable=%v type=%q", legacy.EnableDNS, legacy.DNSType)
	}
	bad := parseNode(t, "trojan", `{"offset_port_node":"10001","host":"node.example.com","enable_dns":true,"dns_type":"bogus"}`)
	if bad.DNSType != "" {
		t.Fatalf("invalid dns_type must be ignored, got %q", bad.DNSType)
	}
}
