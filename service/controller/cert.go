package controller

import (
	"strings"

	"github.com/The-NeXT-Project/NeXT-Server/api"
	"github.com/The-NeXT-Project/NeXT-Server/common/mylego"
)

// effectiveCertConfig resolves the certificate config for a node:
// panel-issued custom_config.cert_config wins when present,
// otherwise the local CertConfig from config.yml is used as-is
// (legacy behavior). The local RejectUnknownSni switch has no
// panel counterpart and is preserved either way. Returns nil when
// neither side configures certificates.
func effectiveCertConfig(config *Config, nodeInfo *api.NodeInfo) *mylego.CertConfig {
	if nodeInfo == nil || nodeInfo.CertConfig == nil {
		if config == nil {
			return nil
		}
		return config.CertConfig
	}
	panel := nodeInfo.CertConfig
	effective := &mylego.CertConfig{
		CertMode:   strings.ToLower(strings.TrimSpace(panel.CertMode)),
		CertDomain: panel.CertDomain,
		CertFile:   panel.CertFile,
		KeyFile:    panel.KeyFile,
		Provider:   panel.Provider,
		Email:      panel.Email,
		DNSEnv:     panel.DNSEnv,
	}
	if config != nil && config.CertConfig != nil {
		effective.RejectUnknownSni = config.CertConfig.RejectUnknownSni
	}
	return effective
}
