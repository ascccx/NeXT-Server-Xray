// Package controller Package generate the InboundConfig used by add inbound
package controller

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"

	"github.com/The-NeXT-Project/NeXT-Server/api"
	"github.com/The-NeXT-Project/NeXT-Server/common/mylego"
)

// InboundBuilder build Inbound config for different protocol.
//
// Panel node types: vmess, vless, trojan, shadowsocks,
// shadowsocks2022, hysteria2, tuic, anytls. The historical four
// keep their previous panel mapping; the rest use the same
// custom_config fields plus the optional ones documented in
// api/sspanel.CustomConfig.
func InboundBuilder(config *Config, nodeInfo *api.NodeInfo, tag string) (*core.InboundHandlerConfig, error) {
	inboundDetourConfig := &conf.InboundDetourConfig{}
	if config.ListenIP != "" {
		ipAddress := net.ParseAddress(config.ListenIP)
		inboundDetourConfig.ListenOn = &conf.Address{Address: ipAddress}
	}
	inboundDetourConfig.PortList = &conf.PortList{
		Range: []conf.PortRange{{From: nodeInfo.Port, To: nodeInfo.Port}},
	}
	inboundDetourConfig.Tag = tag
	inboundDetourConfig.SniffingConfig = &conf.SniffingConfig{
		Enabled:      !config.DisableSniffing,
		DestOverride: conf.StringList{"http", "tls", "quic"},
		RouteOnly:    true,
	}

	nodeType := api.NormalizeNodeType(nodeInfo.NodeType)
	var (
		protocol     string
		proxySetting any
	)
	switch nodeType {
	case api.NodeTypeVMess:
		protocol = "vmess"
		proxySetting = &conf.VMessInboundConfig{}
	case api.NodeTypeVLESS:
		protocol = "vless"
		decryption := nodeInfo.Decryption
		if decryption == "" {
			decryption = "none"
		}
		proxySetting = &conf.VLessInboundConfig{
			Decryption: decryption,
			Flow:       nodeInfo.Flow,
		}
	case api.NodeTypeTrojan:
		protocol = "trojan"
		proxySetting = &conf.TrojanServerConfig{}
	case api.NodeTypeShadowsocks:
		protocol = "shadowsocks"
		// The fork's ShadowsocksServerConfig.Build requires at least
		// one user (the old IVCheck field is gone; IV check is now a
		// per-account flag set in buildSSUser). Panel users are added
		// dynamically afterwards, so seed one random placeholder user
		// that nobody can log in as.
		cipher := strings.ToLower(strings.TrimSpace(nodeInfo.CipherMethod))
		if cipher == "" {
			cipher = "aes-256-gcm"
		}
		proxySetting = &conf.ShadowsocksServerConfig{
			Users: []*conf.ShadowsocksUserConfig{
				{Cipher: cipher, Password: randomHex(32)},
			},
			NetworkList: &conf.NetworkList{"tcp", "udp"},
		}
	case api.NodeTypeShadowsocks2022:
		protocol = "shadowsocks"
		cipher := strings.ToLower(strings.TrimSpace(nodeInfo.CipherMethod))
		if cipher == "" {
			cipher = "2022-blake3-aes-256-gcm"
		}
		// Placeholder user PSK length must match the cipher:
		// 16 bytes for aes-128, 32 bytes otherwise.
		keyLength := 32
		if strings.Contains(cipher, "aes-128") {
			keyLength = 16
		}
		proxySetting = &conf.ShadowsocksServerConfig{
			Cipher:   cipher,
			Password: nodeInfo.ServerKey, // shadowsocks2022 server PSK
			Users: []*conf.ShadowsocksUserConfig{
				{Password: randomBase64(keyLength)},
			},
			NetworkList: &conf.NetworkList{"tcp", "udp"},
		}
	case api.NodeTypeHysteria2:
		protocol = "hysteria"
		proxySetting = &conf.HysteriaServerConfig{Version: 2}
	case api.NodeTypeTUIC:
		protocol = "tuic"
		proxySetting = &conf.TuicServerConfig{
			CongestionControl: nodeInfo.CongestionControl,
			ZeroRttHandshake:  nodeInfo.ZeroRTT,
		}
	case api.NodeTypeAnyTLS:
		protocol = "anytls"
		proxySetting = &conf.AnyTLSServerConfig{
			PaddingScheme: nodeInfo.PaddingScheme,
		}
	default:
		return nil, fmt.Errorf("unsupported node type: %s, only support: vmess, vless, trojan, shadowsocks, shadowsocks2022, hysteria2, tuic and anytls", nodeInfo.NodeType)
	}

	settingBytes, err := json.Marshal(proxySetting)
	if err != nil {
		return nil, fmt.Errorf("marshal proxy %s config failed: %s", nodeInfo.NodeType, err)
	}
	inboundDetourConfig.Protocol = protocol
	setting := json.RawMessage(settingBytes)
	inboundDetourConfig.Settings = &setting

	streamSetting, err := buildStreamSetting(config, nodeInfo, nodeType)
	if err != nil {
		return nil, err
	}
	inboundDetourConfig.StreamSetting = streamSetting

	return inboundDetourConfig.Build()
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func randomBase64(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

// buildStreamSetting maps panel transport/security fields onto the
// fork's streamSettings. Legacy transports removed from the core
// (http/h2/h3, quic) are migrated to xhttp (splithttp) so existing
// panel nodes keep starting after the core upgrade; clients must
// be switched to xhttp as well.
func buildStreamSetting(config *Config, nodeInfo *api.NodeInfo, nodeType string) (*conf.StreamConfig, error) {
	streamSetting := &conf.StreamConfig{}

	transport := strings.ToLower(strings.TrimSpace(nodeInfo.TransportProtocol))
	switch nodeType {
	case api.NodeTypeShadowsocks, api.NodeTypeShadowsocks2022:
		transport = "tcp"
	case api.NodeTypeHysteria2:
		transport = "hysteria"
	case api.NodeTypeTUIC:
		transport = "tuic"
	default:
		if transport == "" {
			transport = "tcp"
		}
	}
	switch transport {
	case "http", "h2", "h3", "quic":
		log.Printf("node type %s: transport %q was removed from xray-core, migrating to xhttp; update clients accordingly", nodeType, transport)
		transport = "xhttp"
	}

	transportProtocol := conf.TransportProtocol(transport)
	networkType, err := transportProtocol.Build()
	if err != nil {
		return nil, fmt.Errorf("convert TransportProtocol failed: %s", err)
	}
	streamSetting.Network = &transportProtocol

	switch networkType {
	case "tcp":
		streamSetting.TCPSettings = &conf.TCPConfig{
			AcceptProxyProtocol: config.EnableProxyProtocol,
			HeaderConfig:        nodeInfo.Header,
		}
	case "websocket":
		// Current core: independent "host" field; putting Host in
		// headers is deprecated and warns on every start.
		streamSetting.WSSettings = &conf.WebSocketConfig{
			AcceptProxyProtocol: config.EnableProxyProtocol,
			Host:                nodeInfo.Host,
			Path:                nodeInfo.Path,
		}
	case "httpupgrade":
		streamSetting.HTTPUPGRADESettings = &conf.HttpUpgradeConfig{
			AcceptProxyProtocol: config.EnableProxyProtocol,
			Host:                nodeInfo.Host,
			Path:                nodeInfo.Path,
		}
	case "splithttp":
		var headers map[string]string
		_ = json.Unmarshal(nodeInfo.Header, &headers)
		streamSetting.SplitHTTPSettings = &conf.SplitHTTPConfig{
			Host:    nodeInfo.Host,
			Path:    nodeInfo.Path,
			Headers: headers,
		}
	case "grpc":
		streamSetting.GRPCSettings = &conf.GRPCConfig{
			ServiceName: nodeInfo.ServiceName,
			Authority:   nodeInfo.Host,
		}
	case "mkcp":
		mtu := uint32(1350)
		upCap := uint32(100)
		downCap := uint32(100)
		streamSetting.KCPSettings = &conf.KCPConfig{
			Mtu:     &mtu,
			UpCap:   &upCap,
			DownCap: &downCap,
		}
	case "hysteria":
		streamSetting.HysteriaSettings = &conf.HysteriaConfig{Version: 2}
		finalMask := &conf.FinalMask{}
		if nodeInfo.UpMbps > 0 || nodeInfo.DownMbps > 0 {
			finalMask.QuicParams = &conf.QuicParamsConfig{
				Congestion: "force-brutal",
				BrutalUp:   conf.Bandwidth(strconv.Itoa(nodeInfo.UpMbps) + "mbps"),
				BrutalDown: conf.Bandwidth(strconv.Itoa(nodeInfo.DownMbps) + "mbps"),
			}
		}
		if nodeInfo.Obfs != "" && nodeInfo.ObfsPassword != "" {
			obfsJSON, err := json.Marshal(map[string]string{"password": nodeInfo.ObfsPassword})
			if err != nil {
				return nil, err
			}
			raw := json.RawMessage(obfsJSON)
			finalMask.Udp = []conf.Mask{{Type: nodeInfo.Obfs, Settings: &raw}}
		}
		if finalMask.QuicParams != nil || len(finalMask.Udp) > 0 {
			streamSetting.FinalMask = finalMask
		}
	case "tuic", "masque", "xdrive":
		// No extra transport settings needed for panel nodes.
	default:
		return nil, fmt.Errorf("unsupported transport protocol: %s", nodeInfo.TransportProtocol)
	}

	if trusted := expandTrustedXForwardedFor(nodeInfo.TrustedXForwardedFor); len(trusted) > 0 {
		streamSetting.SocketSettings = &conf.SocketConfig{TrustedXForwardedFor: trusted}
	}

	security := strings.ToLower(strings.TrimSpace(nodeInfo.Security))
	if security == "" {
		if nodeInfo.EnableTLS {
			security = "tls"
		} else {
			security = "none"
		}
	}

	// The SNI guard only exists on TLS inbounds. A whitelist set on
	// a non-TLS node is ignored with a warning: whatever the panel
	// puts in allowed_sni, the service must still start.
	if security != "tls" && len(nodeInfo.AllowedSNI) > 0 && !(len(nodeInfo.AllowedSNI) == 1 && strings.EqualFold(nodeInfo.AllowedSNI[0], "off")) {
		log.Printf("node type %s: allowed_sni ignored, security=%s is not tls", nodeType, security)
	}

	switch security {
	case "none", "":
		// Shadowsocks carries its own encryption; other protocols
		// without TLS/REALITY rely on the panel operator's choice.
	case "tls":
		// Panel cert_config overrides local CertConfig.
		certConfig := effectiveCertConfig(config, nodeInfo)
		// CertMode "none" historically forces TLS off (backend
		// behind nginx/CDN terminating TLS).
		if certConfig != nil && certConfig.CertMode == "none" {
			if len(nodeInfo.AllowedSNI) > 0 {
				log.Printf("node type %s: allowed_sni ignored, CertMode is none", nodeType)
			}
			break
		}
		if certConfig == nil {
			return nil, fmt.Errorf("node type %s requires TLS but CertConfig is not set (set CertConfig in config.yml or cert_config in panel custom_config)", nodeType)
		}
		guardConfig := *config
		guardConfig.CertConfig = certConfig
		guard, allowedSNI, _, err := effectiveSNIGuard(&guardConfig, nodeInfo)
		if err != nil {
			log.Printf("node type %s: SNI guard disabled: %s", nodeType, err)
			guard, allowedSNI = false, nil
		}
		certFile, keyFile, err := getCertFile(certConfig)
		if err != nil {
			return nil, err
		}
		tlsCert, err := buildSNIGuardedCert(certFile, keyFile, allowedSNI)
		if err != nil {
			// The SNI guard must never take a working node (or the
			// whole service, via the controller's startup panic)
			// down: warn loudly and serve this node without it.
			// Other nodes on the machine are unaffected.
			log.Printf("node type %s: SNI guard disabled: %s", nodeType, err)
			guard = false
			tlsCert, err = buildSNIGuardedCert(certFile, keyFile, nil)
			if err != nil {
				return nil, fmt.Errorf("node type %s: %s", nodeType, err)
			}
		}
		if guard {
			log.Printf("node type %s: SNI guard on, allowed_sni=%s", nodeType, strings.Join(allowedSNI, ","))
		}
		streamSetting.Security = "tls"
		tlsSettings := &conf.TLSConfig{
			RejectUnknownSNI: guard,
			Certs:            []*conf.TLSCertConfig{tlsCert},
		}
		alpn := nodeInfo.ALPN
		if len(alpn) == 0 && (nodeType == api.NodeTypeHysteria2 || nodeType == api.NodeTypeTUIC) {
			alpn = []string{"h3"}
		}
		if len(alpn) > 0 {
			list := conf.StringList(alpn)
			tlsSettings.ALPN = &list
		}
		streamSetting.TLSSettings = tlsSettings
	case "reality":
		if nodeInfo.RealityPrivateKey == "" {
			return nil, fmt.Errorf("node type %s with security=reality requires custom_config reality_private_key", nodeType)
		}
		dest := nodeInfo.RealityDest
		if dest == "" {
			dest = nodeInfo.Host + ":443"
		}
		destJSON, err := json.Marshal(dest)
		if err != nil {
			return nil, err
		}
		serverNames := nodeInfo.RealityServerNames
		if len(serverNames) == 0 && nodeInfo.Host != "" {
			serverNames = []string{nodeInfo.Host}
		}
		shortIDs := nodeInfo.RealityShortIDs
		if len(shortIDs) == 0 {
			shortIDs = []string{""}
		}
		streamSetting.Security = "reality"
		streamSetting.REALITYSettings = &conf.REALITYConfig{
			Dest:         destJSON,
			Xver:         nodeInfo.RealityXver,
			ServerNames:  serverNames,
			PrivateKey:   nodeInfo.RealityPrivateKey,
			MinClientVer: "0.0.0",
			ShortIds:     shortIDs,
			Mldsa65Seed:  nodeInfo.RealityMldsa65Seed,
		}
	default:
		return nil, fmt.Errorf("unsupported security: %s, only support: none, tls and reality", nodeInfo.Security)
	}

	// Support ProxyProtocol for transports without a native flag.
	if networkType != "tcp" && networkType != "websocket" && networkType != "httpupgrade" && config.EnableProxyProtocol {
		streamSetting.SocketSettings = &conf.SocketConfig{
			AcceptProxyProtocol: config.EnableProxyProtocol,
		}
	}

	return streamSetting, nil
}

func getCertFile(certConfig *mylego.CertConfig) (certFile string, keyFile string, err error) {
	switch certConfig.CertMode {
	case "file":
		if certConfig.CertFile == "" || certConfig.KeyFile == "" {
			return "", "", fmt.Errorf("cert file path or key file path not exist")
		}
		return certConfig.CertFile, certConfig.KeyFile, nil
	case "dns":
		lego, err := mylego.New(certConfig)
		if err != nil {
			return "", "", err
		}
		certPath, keyPath, err := lego.DNSCert()
		if err != nil {
			return "", "", err
		}
		return certPath, keyPath, err
	case "http", "tls":
		lego, err := mylego.New(certConfig)
		if err != nil {
			return "", "", err
		}
		certPath, keyPath, err := lego.HTTPCert()
		if err != nil {
			return "", "", err
		}
		return certPath, keyPath, err
	default:
		return "", "", fmt.Errorf("unsupported certmode: %s", certConfig.CertMode)
	}
}
