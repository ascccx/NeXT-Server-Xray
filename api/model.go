package api

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"

	"github.com/xtls/xray-core/infra/conf"
)

var (
	// ErrUserNotModified is returned when the user list is not modified.
	ErrUserNotModified = errors.New("users not modified")
	// ErrNodeNotEnabled is returned when the node is not enabled.
	ErrNodeNotEnabled = errors.New("node not enabled")
	// ErrNodeNotFound is returned when the node is not found.
	ErrNodeNotFound = errors.New("node not found")
	// ErrNodeOutOfBandwidth is returned when the node is out of bandwidth.
	ErrNodeOutOfBandwidth = errors.New("node out of bandwidth")
	// ErrNodeNotModified is returned when the node info is not modified.
	ErrNodeNotModified = errors.New("node not modified")
	// ErrRuleNotModified is returned when the rule list is not modified.
	ErrRuleNotModified = errors.New("rules not modified")
)

// Config API config
type Config struct {
	APIHost      string  `mapstructure:"ApiHost"`
	NodeID       int     `mapstructure:"NodeID"`
	Key          string  `mapstructure:"ApiKey"`
	NodeType     string  `mapstructure:"NodeType"`
	Timeout      int     `mapstructure:"Timeout"`
	SpeedLimit   float64 `mapstructure:"SpeedLimit"`
	DeviceLimit  int     `mapstructure:"DeviceLimit"`
	RuleListPath string  `mapstructure:"RuleListPath"`
}

// Supported panel node types. The first four are the historical
// SSPanel types and keep working with unchanged panel configs; the
// rest were added with the wyx2685/xray-core upgrade.
const (
	NodeTypeVMess           = "vmess"
	NodeTypeVLESS           = "vless"
	NodeTypeTrojan          = "trojan"
	NodeTypeShadowsocks     = "shadowsocks"
	NodeTypeShadowsocks2022 = "shadowsocks2022"
	NodeTypeHysteria2       = "hysteria2"
	NodeTypeTUIC            = "tuic"
	NodeTypeAnyTLS          = "anytls"
	// NodeTypeAuto (or empty) in config.yml means the protocol is
	// resolved from the panel node sort at sync time.
	NodeTypeAuto = "auto"
)

type NodeInfo struct {
	// NodeType must be one of vmess, vless, trojan, shadowsocks,
	// shadowsocks2022, hysteria2, tuic or anytls.
	NodeType          string
	NodeID            int
	Port              uint32
	SpeedLimit        uint64 // Bps
	AlterID           uint16
	TransportProtocol string
	FakeType          string
	Host              string
	Path              string
	EnableTLS         bool
	// Security is "", "none", "tls" or "reality". When empty it is
	// derived from EnableTLS for backward compatibility.
	Security         string
	CipherMethod     string
	ServerKey        string
	ServiceName      string
	Header           json.RawMessage
	ALPN             []string
	NameServerConfig []*conf.NameServerConfig

	// Strict SNI guard (TLS only, not REALITY). AllowedSNI is the
	// only panel knob: non-empty means the guard is on and only
	// those SNI names are accepted. When empty, the local
	// CertConfig.RejectUnknownSni switch (config.yml, default off)
	// decides, with the certificate CN/SAN as implicit whitelist.
	AllowedSNI []string

	// TrustedXForwardedFor lists trusted header names; when one
	// is present, X-Forwarded-For gives the real client IP
	// (sockopt.trustedXForwardedFor). "cloudflare" expands to
	// CF-Connecting-IP.
	TrustedXForwardedFor []string

	// VLESS
	Flow       string // e.g. "xtls-rprx-vision"; empty means no flow
	Decryption string // VLESS encryption decryption string; empty means "none"

	// REALITY (Security == "reality")
	RealityDest        string   // target "host:port"; defaults to Host:443
	RealityServerNames []string // defaults to [Host]
	RealityPrivateKey  string
	RealityShortIDs    []string // defaults to [""]
	RealityXver        uint64
	RealityMldsa65Seed string

	// Hysteria2
	UpMbps       int
	DownMbps     int
	Obfs         string // e.g. "salamander"
	ObfsPassword string

	// TUIC
	CongestionControl string // cubic (default), bbr, new_reno
	ZeroRTT           bool

	// AnyTLS
	PaddingScheme []string

	// EnableDNS / DNSType are panel-issued outbound DNS settings
	// (custom_config.enable_dns / dns_type). EnableDNS nil means
	// the panel did not issue it; DNSType empty likewise. Issued
	// values override local ControllerConfig.EnableDNS/DNSType,
	// so a minimal config.yml needs neither.
	EnableDNS *bool
	DNSType   string

	// CertConfig is the panel-issued certificate config
	// (custom_config.cert_config). When set it overrides the
	// local CertConfig in config.yml; nil keeps local behavior.
	CertConfig *PanelCertConfig
}

// PanelCertConfig mirrors custom_config.cert_config. CertMode is
// none (backend serves no TLS, e.g. behind nginx), file, dns or
// http (lego issuance/renewal).
type PanelCertConfig struct {
	CertMode   string
	CertDomain string
	CertFile   string
	KeyFile    string
	Provider   string
	Email      string
	DNSEnv     map[string]string
}

// NormalizeNodeType maps panel node type aliases to the canonical
// names above. Unknown types are returned lower-cased and trimmed so
// callers can report them verbatim.
func NormalizeNodeType(nodeType string) string {
	switch strings.ToLower(strings.TrimSpace(nodeType)) {
	case "vmess":
		return NodeTypeVMess
	case "vless":
		return NodeTypeVLESS
	case "trojan":
		return NodeTypeTrojan
	case "shadowsocks", "ss":
		return NodeTypeShadowsocks
	case "shadowsocks2022", "shadowsocks-2022", "ss2022":
		return NodeTypeShadowsocks2022
	case "hysteria2", "hysteria", "hy2":
		return NodeTypeHysteria2
	case "tuic":
		return NodeTypeTUIC
	case "anytls":
		return NodeTypeAnyTLS
	default:
		return strings.ToLower(strings.TrimSpace(nodeType))
	}
}

// IsSupportedNodeType reports whether the (already normalized) node
// type can be served from panel data.
func IsSupportedNodeType(nodeType string) bool {
	switch nodeType {
	case NodeTypeVMess, NodeTypeVLESS, NodeTypeTrojan,
		NodeTypeShadowsocks, NodeTypeShadowsocks2022,
		NodeTypeHysteria2, NodeTypeTUIC, NodeTypeAnyTLS:
		return true
	default:
		return false
	}
}

type UserInfo struct {
	UID         int
	Email       string
	UUID        string
	Passwd      string
	Port        uint32
	AlterID     uint16
	Method      string
	SpeedLimit  uint64 // Bps
	DeviceLimit int
}

type OnlineUser struct {
	UID int
	IP  string
}

type UserTraffic struct {
	UID      int
	Email    string
	Upload   int64
	Download int64
}

type ClientInfo struct {
	APIHost  string
	NodeID   int
	Key      string
	NodeType string
}

type DetectRule struct {
	ID      int
	Pattern *regexp.Regexp
}

type DetectResult struct {
	UID    int
	RuleID int
}

// IsAutoNodeType reports whether the local NodeType asks for
// panel-driven protocol resolution ("auto" or empty).
func IsAutoNodeType(nodeType string) bool {
	normalized := strings.ToLower(strings.TrimSpace(nodeType))
	return normalized == "" || normalized == NodeTypeAuto
}

// NodeTypeFromSort maps the panel node sort to a node type:
// 0=shadowsocks, 1=shadowsocks2022, 2=trojan, 3=vmess, 4=vless,
// 5=anytls, 6=hysteria2, 7=tuic.
func NodeTypeFromSort(sort int) (string, bool) {
	switch sort {
	case 0:
		return NodeTypeShadowsocks, true
	case 1:
		return NodeTypeShadowsocks2022, true
	case 2:
		return NodeTypeTrojan, true
	case 3:
		return NodeTypeVMess, true
	case 4:
		return NodeTypeVLESS, true
	case 5:
		return NodeTypeAnyTLS, true
	case 6:
		return NodeTypeHysteria2, true
	case 7:
		return NodeTypeTUIC, true
	default:
		return "", false
	}
}
