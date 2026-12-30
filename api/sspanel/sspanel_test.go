package sspanel

import (
	"encoding/json"
	"testing"

	"github.com/The-NeXT-Project/NeXT-Server/api"
)

func parseNode(t *testing.T, nodeType, customConfig string) *api.NodeInfo {
	t.Helper()
	c := &APIClient{NodeID: 1, NodeType: nodeType}
	info, err := c.ParseSSPanelNodeInfo(&NodeInfoResponse{
		CustomConfig: json.RawMessage(customConfig),
	})
	if err != nil {
		t.Fatalf("ParseSSPanelNodeInfo(%s): %v", nodeType, err)
	}
	return info
}

// Historical SSPanel configs must parse exactly as before.
func TestParseLegacyNodeTypes(t *testing.T) {
	vmess := parseNode(t, "vmess", `{"offset_port_node":"10001","network":"ws","security":"tls","host":"example.com","path":"/ws"}`)
	if vmess.NodeType != "vmess" || vmess.TransportProtocol != "ws" || !vmess.EnableTLS || vmess.Security != "tls" || vmess.Port != 10001 {
		t.Fatalf("vmess parsed wrong: %+v", vmess)
	}

	vmessPlain := parseNode(t, "vmess", `{"offset_port_node":"10002","network":"tcp"}`)
	if vmessPlain.EnableTLS || vmessPlain.Security != "none" {
		t.Fatalf("vmess without security must stay plain: %+v", vmessPlain)
	}

	trojan := parseNode(t, "trojan", `{"offset_port_node":"10003","host":"example.com"}`)
	if !trojan.EnableTLS || trojan.Security != "tls" || trojan.TransportProtocol != "tcp" {
		t.Fatalf("trojan must default to TLS over tcp: %+v", trojan)
	}

	ss := parseNode(t, "shadowsocks", `{"offset_port_node":"10004","method":"aes-256-gcm"}`)
	if ss.TransportProtocol != "tcp" || ss.CipherMethod != "aes-256-gcm" {
		t.Fatalf("shadowsocks parsed wrong: %+v", ss)
	}

	ss2022 := parseNode(t, "shadowsocks2022", `{"offset_port_node":"10005","method":"2022-blake3-aes-128-gcm","server_key":"c2VydmVy"}`)
	if ss2022.CipherMethod != "2022-blake3-aes-128-gcm" || ss2022.ServerKey != "c2VydmVy" {
		t.Fatalf("shadowsocks2022 parsed wrong: %+v", ss2022)
	}
}

func TestParseNewNodeTypes(t *testing.T) {
	vless := parseNode(t, "vless", `{"offset_port_node":"20001","network":"xhttp","security":"reality","host":"example.com","path":"/x","flow":"xtls-rprx-vision","reality_private_key":"priv","reality_short_ids":["abcd"]}`)
	if vless.NodeType != "vless" || vless.Security != "reality" || vless.Flow != "xtls-rprx-vision" ||
		vless.RealityPrivateKey != "priv" || len(vless.RealityShortIDs) != 1 {
		t.Fatalf("vless parsed wrong: %+v", vless)
	}

	hy2 := parseNode(t, "hysteria2", `{"offset_port_node":"20002","host":"example.com","up_mbps":100,"down_mbps":200,"obfs":"salamander","obfs_password":"pw"}`)
	if hy2.TransportProtocol != "hysteria" || !hy2.EnableTLS || hy2.UpMbps != 100 || hy2.Obfs != "salamander" {
		t.Fatalf("hysteria2 parsed wrong: %+v", hy2)
	}

	// Alias used by some panels.
	hy2Alias := parseNode(t, "hy2", `{"offset_port_node":"20003","host":"example.com"}`)
	if hy2Alias.NodeType != "hysteria2" {
		t.Fatalf("hy2 alias not normalized: %+v", hy2Alias)
	}

	tuic := parseNode(t, "tuic", `{"offset_port_node":"20004","host":"example.com","congestion_control":"bbr","zero_rtt":true}`)
	if tuic.TransportProtocol != "tuic" || !tuic.EnableTLS || tuic.CongestionControl != "bbr" || !tuic.ZeroRTT {
		t.Fatalf("tuic parsed wrong: %+v", tuic)
	}

	anytls := parseNode(t, "anytls", `{"offset_port_node":"20005","host":"example.com"}`)
	if anytls.TransportProtocol != "tcp" || !anytls.EnableTLS || anytls.Security != "tls" {
		t.Fatalf("anytls parsed wrong: %+v", anytls)
	}
}

func TestParseUnsupportedNodeType(t *testing.T) {
	c := &APIClient{NodeID: 1, NodeType: "wireguard"}
	_, err := c.ParseSSPanelNodeInfo(&NodeInfoResponse{
		CustomConfig: json.RawMessage(`{"offset_port_node":"30001"}`),
	})
	if err == nil {
		t.Fatal("expected error for unsupported panel node type")
	}
}

func TestParseSNIGuardFields(t *testing.T) {
	// Unset: empty whitelist = historical behaviour (local switch
	// decides at inbound build time).
	unset := parseNode(t, "trojan", `{"offset_port_node":"40001","host":"node.example.com"}`)
	if len(unset.AllowedSNI) != 0 {
		t.Fatalf("unset allowed_sni parsed wrong: %+v", unset)
	}

	on := parseNode(t, "trojan", `{"offset_port_node":"40003","host":"node.example.com","allowed_sni":["Node.Example.com","*.example.com","node.example.com"]}`)

	// Panels commonly emit a plain string instead of an array; both
	// forms must parse (a string form previously panicked the node).
	strForm := parseNode(t, "trojan", `{"offset_port_user":"52531","offset_port_node":"8888","host":"node.example.com","allowed_sni":"node.example.com","allow_insecure":"1"}`)
	if len(strForm.AllowedSNI) != 1 || strForm.AllowedSNI[0] != "node.example.com" {
		t.Fatalf("string allowed_sni parsed wrong: %v", strForm.AllowedSNI)
	}
	if len(on.AllowedSNI) != 2 || on.AllowedSNI[0] != "*.example.com" || on.AllowedSNI[1] != "node.example.com" {
		t.Fatalf("allowed_sni not normalized/deduped: %v", on.AllowedSNI)
	}

	// Malformed whitelist: node still loads, guard disabled later.
	bad := parseNode(t, "trojan", `{"offset_port_node":"40006","host":"node.example.com","allowed_sni":"bad_name!.example.com"}`)
	if len(bad.AllowedSNI) != 1 {
		t.Fatalf("malformed allowed_sni must not fail node parse: %+v", bad)
	}
}
