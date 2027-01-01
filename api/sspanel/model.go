package sspanel

import (
	"encoding/json"

	"github.com/The-NeXT-Project/NeXT-Server/api"
)

// NodeInfoResponse is the response of node
type NodeInfoResponse struct {
	SpeedLimit      float64         `json:"node_speedlimit"`
	Sort            int             `json:"sort"`
	RawServerString string          `json:"server"`
	CustomConfig    json.RawMessage `json:"custom_config"`
	Type            string          `json:"type"`
	Version         string          `json:"version"`
}

// CustomConfig is the SSPanel custom_config object. The first block
// is the historical field set; existing panels keep working without
// any of the optional fields below them. The optional fields are only
// read for the node types that need them (vless / hysteria2 / tuic /
// anytls / REALITY) and may be omitted everywhere else.
type CustomConfig struct {
	OffsetPortNode string          `json:"offset_port_node"`
	Host           string          `json:"host"`
	Method         string          `json:"method"`
	TLS            string          `json:"tls"`
	Network        string          `json:"network"`
	Security       string          `json:"security"`
	Path           string          `json:"path"`
	VerifyCert     bool            `json:"verify_cert"`
	Header         json.RawMessage `json:"header"`
	AllowInsecure  string          `json:"allow_insecure"`
	ServerKey      string          `json:"server_key"`
	ServiceName    string          `json:"servicename"`

	// Optional, added with the wyx2685/xray-core upgrade.
	ALPN api.StringList `json:"alpn"`

	// Strict SNI guard (TLS nodes): the only panel knob. AllowedSNI
	// non-empty turns the guard on, accepting only those SNI names.
	// When empty, local CertConfig.RejectUnknownSni (config.yml,
	// default off) decides, with cert CN/SAN as implicit whitelist.
	AllowedSNI api.StringList `json:"allowed_sni"`

	// Trusted header names for X-Forwarded-For, comma separated,
	// or "cloudflare" for CF-Connecting-IP.
	TrustedXForwardedFor api.StringList `json:"trusted_x_forwarded_for"`

	// VLESS
	Flow       string `json:"flow"`
	Decryption string `json:"decryption"`

	// REALITY (security: "reality")
	RealityDest        string         `json:"reality_dest"`
	RealityServerNames api.StringList `json:"reality_server_names"`
	RealityPrivateKey  string         `json:"reality_private_key"`
	RealityShortIDs    api.StringList `json:"reality_short_ids"`
	RealityXver        uint64         `json:"reality_xver"`
	RealityMldsa65Seed string         `json:"reality_mldsa65_seed"`

	// Hysteria2
	UpMbps       int    `json:"up_mbps"`
	DownMbps     int    `json:"down_mbps"`
	Obfs         string `json:"obfs"`
	ObfsPassword string `json:"obfs_password"`

	// TUIC
	CongestionControl string `json:"congestion_control"`
	ZeroRTT           bool   `json:"zero_rtt"`

	// AnyTLS
	PaddingScheme api.StringList `json:"padding_scheme"`

	// Outbound DNS issued by the panel; when present it overrides
	// local ControllerConfig.EnableDNS/DNSType.
	EnableDNS *api.FlexBool `json:"enable_dns"`
	DNSType   string        `json:"dns_type"`

	// CertConfig issued by the panel; when present it overrides
	// the local CertConfig in config.yml.
	CertConfig *PanelCertConfig `json:"cert_config"`
}

// PanelCertConfig is custom_config.cert_config.
type PanelCertConfig struct {
	CertMode   string            `json:"cert_mode"`
	CertDomain string            `json:"cert_domain"`
	CertFile   string            `json:"cert_file"`
	KeyFile    string            `json:"key_file"`
	Provider   string            `json:"provider"`
	Email      string            `json:"email"`
	DNSEnv     map[string]string `json:"dns_env"`
}

// UserResponse is the response of user
type UserResponse struct {
	ID         int     `json:"id"`
	Passwd     string  `json:"passwd"`
	Port       uint32  `json:"port"`
	Method     string  `json:"method"`
	SpeedLimit float64 `json:"node_speedlimit"`
	UUID       string  `json:"uuid"`
}

// Response is the common response
type Response struct {
	Ret  uint            `json:"ret"`
	Data json.RawMessage `json:"data"`
	Msg  string          `json:"msg"`
}

// PostData is the data structure of post data
type PostData struct {
	Data interface{} `json:"data"`
}

// OnlineUser is the data structure of online user
type OnlineUser struct {
	UID int    `json:"user_id"`
	IP  string `json:"ip"`
}

// UserTraffic is the data structure of traffic
type UserTraffic struct {
	UID      int   `json:"user_id"`
	Upload   int64 `json:"u"`
	Download int64 `json:"d"`
}

type RuleItem struct {
	ID      int    `json:"id"`
	Content string `json:"regex"`
}

type IllegalItem struct {
	ID  int `json:"list_id"`
	UID int `json:"user_id"`
}
