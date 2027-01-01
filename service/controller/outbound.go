package controller

import (
	"encoding/json"
	"log"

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

	// Freedom Protocol setting. Panel-issued enable_dns/dns_type
	// override local ControllerConfig values independently, so a
	// minimal config.yml needs neither.
	enableDNS, dnsType := config.EnableDNS, config.DNSType
	if nodeInfo != nil {
		if nodeInfo.EnableDNS != nil {
			enableDNS = *nodeInfo.EnableDNS
		}
		if nodeInfo.DNSType != "" {
			dnsType = nodeInfo.DNSType
		}
	}
	var domainStrategy = "AsIs"
	if enableDNS {
		if dnsType != "" {
			if normalized, ok := api.NormalizeDNSType(dnsType); ok && normalized != "" {
				domainStrategy = normalized
			} else {
				log.Printf("dns_type %q is invalid (want AsIs/UseIP/UseIPv4/UseIPv6); falling back to UseIP", dnsType)
				domainStrategy = "UseIP"
			}
		} else {
			domainStrategy = "UseIP"
		}
	}

	// Current core: the strategy lives in
	// streamSettings.sockopt.domainStrategy. The legacy
	// settings.domainStrategy / targetStrategy keys are deprecated
	// and log a warning on every start, so never emit them.
	if domainStrategy != "AsIs" {
		outboundDetourConfig.StreamSetting = &conf.StreamConfig{
			SocketSettings: &conf.SocketConfig{DomainStrategy: domainStrategy},
		}
	}
	setting := json.RawMessage("{}")
	outboundDetourConfig.Settings = &setting

	return outboundDetourConfig.Build()
}
