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
