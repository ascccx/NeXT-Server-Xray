package controller

import (
	"encoding/json"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"

	"github.com/The-NeXT-Project/NeXT-Server/api"
)

// OutboundBuilder build freedom outbound config for addOutbound
func OutboundBuilder(config *Config, nodeInfo *api.NodeInfo, tag string) (*core.OutboundHandlerConfig, error) {
	outboundDetourConfig := &conf.OutboundDetourConfig{}
	outboundDetourConfig.Protocol = "freedom"
	outboundDetourConfig.Tag = tag

	// Build Send IP address
	if config.SendIP != "" {
		ipAddress := net.ParseAddress(config.SendIP).String()
		outboundDetourConfig.SendThrough = &ipAddress
	}

	// Freedom Protocol setting
	var domainStrategy = "Asis"

	if config.EnableDNS {
		if config.DNSType != "" {
			domainStrategy = config.DNSType
		} else {
			domainStrategy = "UseIP"
		}
	}

	// Current core: the strategy lives in
	// streamSettings.sockopt.domainStrategy. The legacy
	// settings.domainStrategy / targetStrategy keys are deprecated
	// and log a warning on every start, so never emit them.
	if domainStrategy != "Asis" {
		outboundDetourConfig.StreamSetting = &conf.StreamConfig{
			SocketSettings: &conf.SocketConfig{DomainStrategy: domainStrategy},
		}
	}
	setting := json.RawMessage("{}")
	outboundDetourConfig.Settings = &setting
	_ = nodeInfo

	return outboundDetourConfig.Build()
}
