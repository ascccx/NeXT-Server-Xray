package controller

import (
	"testing"

	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/transport/internet"

	"github.com/The-NeXT-Project/NeXT-Server/api"
)

func TestOutboundBuilderUsesSockoptDomainStrategy(t *testing.T) {
	out, err := OutboundBuilder(&Config{EnableDNS: true}, &api.NodeInfo{NodeType: "trojan"}, "trojan_out")
	if err != nil {
		t.Fatal(err)
	}
	msg, err := out.SenderSettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	sender, ok := msg.(*proxyman.SenderConfig)
	if !ok {
		t.Fatalf("sender settings type %T", msg)
	}
	stream := sender.StreamSettings
	if stream.SocketSettings == nil || stream.SocketSettings.DomainStrategy != internet.DomainStrategy_USE_IP {
		t.Fatalf("sockopt domainStrategy not UseIP: %+v", stream.SocketSettings)
	}
	if _, err := OutboundBuilder(&Config{}, &api.NodeInfo{NodeType: "trojan"}, "trojan_out"); err != nil {
		t.Fatal(err)
	}
}

func outboundStrategy(t *testing.T, config *Config, nodeInfo *api.NodeInfo) internet.DomainStrategy {
	t.Helper()
	out, err := OutboundBuilder(config, nodeInfo, "trojan_out")
	if err != nil {
		t.Fatal(err)
	}
	msg, err := out.SenderSettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	stream := msg.(*proxyman.SenderConfig).StreamSettings
	if stream == nil || stream.SocketSettings == nil {
		return internet.DomainStrategy_AS_IS
	}
	return stream.SocketSettings.DomainStrategy
}

func TestOutboundPanelDNSOverridesLocal(t *testing.T) {
	yes, no := true, false
	// Panel enables DNS over local off, minimal config.yml.
	if got := outboundStrategy(t, &Config{}, &api.NodeInfo{EnableDNS: &yes, DNSType: "UseIP"}); got != internet.DomainStrategy_USE_IP {
		t.Fatalf("panel enable_dns/dns_type: got %v want UseIP", got)
	}
	// Panel enable without type defaults to UseIP.
	if got := outboundStrategy(t, &Config{}, &api.NodeInfo{EnableDNS: &yes}); got != internet.DomainStrategy_USE_IP {
		t.Fatalf("panel enable_dns only: got %v want UseIP", got)
	}
	// Panel explicit false wins over local on.
	if got := outboundStrategy(t, &Config{EnableDNS: true, DNSType: "UseIPv4"}, &api.NodeInfo{EnableDNS: &no}); got != internet.DomainStrategy_AS_IS {
		t.Fatalf("panel enable_dns=false: got %v want AsIs", got)
	}
	// Panel type wins over local type; local enable kept.
	if got := outboundStrategy(t, &Config{EnableDNS: true, DNSType: "UseIP"}, &api.NodeInfo{DNSType: "UseIPv6"}); got != internet.DomainStrategy_USE_IP6 {
		t.Fatalf("panel dns_type: got %v want UseIPv6", got)
	}
	// Nothing issued: local behavior unchanged.
	if got := outboundStrategy(t, &Config{EnableDNS: true, DNSType: "UseIPv4"}, &api.NodeInfo{}); got != internet.DomainStrategy_USE_IP4 {
		t.Fatalf("local only: got %v want UseIPv4", got)
	}
	// Invalid type soft-fails to UseIP instead of erroring.
	if got := outboundStrategy(t, &Config{}, &api.NodeInfo{EnableDNS: &yes, DNSType: "bogus"}); got != internet.DomainStrategy_USE_IP {
		t.Fatalf("invalid dns_type: got %v want UseIP fallback", got)
	}
}
