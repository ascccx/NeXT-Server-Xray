package sspanel

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-resty/resty/v2"

	"github.com/The-NeXT-Project/NeXT-Server/api"
)

// APIClient create an api client to the panel.
type APIClient struct {
	client   *resty.Client
	APIHost  string
	NodeID   int
	Key      string
	NodeType string
	// configuredNodeType is the raw config.yml value; NodeType
	// holds the resolved protocol after the first sync so
	// Describe() reports it, while auto resolution must keep
	// following panel sort changes.
	configuredNodeType string
	configuredSet      bool
	SpeedLimit         float64
	DeviceLimit        int
	LocalRuleList      []api.DetectRule
	LastReportOnline   map[int]int
	access             sync.Mutex
	version            string
	eTags              map[string]string
}

// New create api instance
func New(apiConfig *api.Config) *APIClient {
	client := resty.New()
	client.SetRetryCount(3)

	if apiConfig.Timeout > 0 {
		client.SetTimeout(time.Duration(apiConfig.Timeout) * time.Second)
	} else {
		client.SetTimeout(5 * time.Second)
	}

	client.OnError(func(req *resty.Request, err error) {
		var v *resty.ResponseError
		if errors.As(err, &v) {
			// v.Response contains the last response from the server
			// v.Err contains the original error
			log.Print(v.Err)
		}
	})

	client.SetBaseURL(apiConfig.APIHost)
	// Create Key for each requests
	client.SetQueryParam("key", apiConfig.Key)
	// Add support for muKey
	client.SetQueryParam("muKey", apiConfig.Key)
	// Read local rule list
	localRuleList := readLocalRuleList(apiConfig.RuleListPath)

	return &APIClient{
		client:             client,
		NodeID:             apiConfig.NodeID,
		Key:                apiConfig.Key,
		APIHost:            apiConfig.APIHost,
		NodeType:           apiConfig.NodeType,
		configuredNodeType: apiConfig.NodeType,
		configuredSet:      true,
		SpeedLimit:         apiConfig.SpeedLimit,
		DeviceLimit:        apiConfig.DeviceLimit,
		LocalRuleList:      localRuleList,
		LastReportOnline:   make(map[int]int),
		eTags:              make(map[string]string),
	}
}

// readLocalRuleList reads the local rule list file
func readLocalRuleList(path string) (LocalRuleList []api.DetectRule) {
	LocalRuleList = make([]api.DetectRule, 0)

	if path != "" {
		// open the file
		file, err := os.Open(path)

		defer func(file *os.File) {
			err := file.Close()
			if err != nil {
				log.Printf("Error when closing file: %s", err)
			}
		}(file)
		// handle errors while opening
		if err != nil {
			log.Printf("Error when opening file: %s", err)
			return LocalRuleList
		}

		fileScanner := bufio.NewScanner(file)
		// read line by line
		for fileScanner.Scan() {
			LocalRuleList = append(LocalRuleList, api.DetectRule{
				ID:      -1,
				Pattern: regexp.MustCompile(fileScanner.Text()),
			})
		}
		// handle first encountered error while reading
		if err := fileScanner.Err(); err != nil {
			log.Fatalf("Error while reading file: %s", err)
			return
		}
	}

	return LocalRuleList
}

// Describe return a description of the client
func (c *APIClient) Describe() api.ClientInfo {
	return api.ClientInfo{APIHost: c.APIHost, NodeID: c.NodeID, Key: c.Key, NodeType: c.NodeType}
}

// Debug set the client debug for client
func (c *APIClient) Debug() {
	c.client.SetDebug(true)
}

func (c *APIClient) assembleURL(path string) string {
	return c.APIHost + path
}

func (c *APIClient) parseResponse(res *resty.Response, path string, err error) (*Response, error) {
	if err != nil {
		return nil, fmt.Errorf("request %s failed: %s", c.assembleURL(path), err)
	}

	if res.StatusCode() > 299 {
		body := res.Body()
		return nil, fmt.Errorf("request %s failed: %s, %v", c.assembleURL(path), string(body), err)
	}

	response := res.Result().(*Response)

	if response.Ret == 0 {
		switch response.Msg {
		case "Node not found.":
			return nil, api.ErrNodeNotFound
		case "Node is not enabled.":
			return nil, api.ErrNodeNotEnabled
		case "Node out of bandwidth.":
			return nil, api.ErrNodeOutOfBandwidth
		}

		res, _ := json.Marshal(&response)
		return nil, fmt.Errorf("ret %s invalid", string(res))
	}

	return response, nil
}

// ResetETags clears cached ETags so the next sync fetches full
// node/user/rule data. Called across hide/show transitions where
// ETags may not change while local state was torn down.
func (c *APIClient) ResetETags() {
	for k := range c.eTags {
		c.eTags[k] = ""
	}
}

// GetNodeInfo will pull NodeInfo Config from SSPanel
func (c *APIClient) GetNodeInfo() (nodeInfo *api.NodeInfo, err error) {
	path := fmt.Sprintf("/mod_mu/nodes/%d/info", c.NodeID)
	res, err := c.client.R().
		SetResult(&Response{}).
		SetHeader("If-None-Match", c.eTags["node"]).
		ForceContentType("application/json").
		Get(path)
	// Etag identifier for a specific version of a resource. StatusCode = 304 means no changed
	if res != nil {
		if res.StatusCode() == 304 {
			return nil, api.ErrNodeNotModified
		}

	}

	response, err := c.parseResponse(res, path, err)
	if err != nil {
		// Do not cache ETag from error (e.g. node hidden)
		// responses, or re-enabling may return 304 forever.
		c.eTags["node"] = ""
		return nil, err
	}
	if res != nil && res.Header().Get("ETag") != "" {
		c.eTags["node"] = res.Header().Get("ETag")
	}

	nodeInfoResponse := new(NodeInfoResponse)

	if err := json.Unmarshal(response.Data, nodeInfoResponse); err != nil {
		return nil, fmt.Errorf("unmarshal %s failed: %s", reflect.TypeOf(nodeInfoResponse), err)
	}

	nodeInfo, err = c.ParseSSPanelNodeInfo(nodeInfoResponse)
	if err != nil {
		res, _ := json.Marshal(nodeInfoResponse)
		return nil, fmt.Errorf(
			"parse node info failed: %s, \n"+
				"Error: %s, \nPlease check the doc of custom_config for help:"+
				" https://nextpanel.dev/docs/configuration/custom-config",
			string(res), err)
	}

	return nodeInfo, nil
}

// GetUserList will pull user form WebAPI
func (c *APIClient) GetUserList() (UserList *[]api.UserInfo, err error) {
	path := "/mod_mu/users"
	res, err := c.client.R().
		SetQueryParam("node_id", strconv.Itoa(c.NodeID)).
		SetHeader("If-None-Match", c.eTags["users"]).
		SetResult(&Response{}).
		ForceContentType("application/json").
		Get(path)
	// Etag identifier for a specific version of a resource. StatusCode = 304 means no change
	// https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Status/304
	if res != nil {
		if res.StatusCode() == 304 {
			return nil, api.ErrUserNotModified
		}

	}

	response, err := c.parseResponse(res, path, err)
	if err != nil {
		// Clear users ETag when WebAPI error occurs, or it can't recover
		c.eTags["users"] = ""
		return nil, err
	}
	if res != nil && res.Header().Get("ETag") != "" {
		c.eTags["users"] = res.Header().Get("ETag")
	}

	userListResponse := new([]UserResponse)

	if err := json.Unmarshal(response.Data, userListResponse); err != nil {
		return nil, fmt.Errorf("unmarshal %s failed: %s", reflect.TypeOf(userListResponse), err)
	}

	userList, err := c.ParseUserListResponse(userListResponse)
	if err != nil {
		res, _ := json.Marshal(userListResponse)
		return nil, fmt.Errorf("parse user list failed: %s", string(res))
	}

	return userList, nil
}

// ReportNodeOnlineUsers reports online user ip
func (c *APIClient) ReportNodeOnlineUsers(onlineUserList *[]api.OnlineUser) error {
	c.access.Lock()
	defer c.access.Unlock()
	reportOnline := make(map[int]int)
	data := make([]OnlineUser, len(*onlineUserList))

	for i, user := range *onlineUserList {
		data[i] = OnlineUser{UID: user.UID, IP: user.IP}
		reportOnline[user.UID]++ // will start from 1 if key doesn't exist
	}

	c.LastReportOnline = reportOnline // Update LastReportOnline

	postData := &PostData{Data: data}
	path := "/mod_mu/users/aliveip"

	res, err := c.client.R().
		SetQueryParam("node_id", strconv.Itoa(c.NodeID)).
		SetBody(postData).
		SetResult(&Response{}).
		ForceContentType("application/json").
		Post(path)

	_, err = c.parseResponse(res, path, err)
	if err != nil {
		return err
	}

	return nil
}

// ReportUserTraffic reports the user traffic
func (c *APIClient) ReportUserTraffic(userTraffic *[]api.UserTraffic) error {
	data := make([]UserTraffic, len(*userTraffic))

	for i, traffic := range *userTraffic {
		data[i] = UserTraffic{
			UID:      traffic.UID,
			Upload:   traffic.Upload,
			Download: traffic.Download}
	}

	postData := &PostData{Data: data}
	path := "/mod_mu/users/traffic"

	res, err := c.client.R().
		SetQueryParam("node_id", strconv.Itoa(c.NodeID)).
		SetBody(postData).
		SetResult(&Response{}).
		ForceContentType("application/json").
		Post(path)

	_, err = c.parseResponse(res, path, err)
	if err != nil {
		return err
	}

	return nil
}

// GetNodeRule will pull the audit rule form SSPanel
func (c *APIClient) GetNodeRule() (*[]api.DetectRule, error) {
	ruleList := c.LocalRuleList
	path := "/mod_mu/func/detect_rules"

	res, err := c.client.R().
		SetResult(&Response{}).
		SetHeader("If-None-Match", c.eTags["rules"]).
		ForceContentType("application/json").
		Get(path)
	// Etag identifier for a specific version of a resource. StatusCode = 304 means no changed
	if res != nil {
		if res.StatusCode() == 304 {
			return nil, api.ErrRuleNotModified
		}

	}

	response, err := c.parseResponse(res, path, err)
	if err != nil {
		c.eTags["rules"] = ""
		return nil, err
	}
	if res != nil && res.Header().Get("ETag") != "" {
		c.eTags["rules"] = res.Header().Get("ETag")
	}

	ruleListResponse := new([]RuleItem)

	if err := json.Unmarshal(response.Data, ruleListResponse); err != nil {
		return nil, fmt.Errorf("unmarshal %s failed: %s", reflect.TypeOf(ruleListResponse), err)
	}

	for _, r := range *ruleListResponse {
		ruleList = append(ruleList, api.DetectRule{
			ID:      r.ID,
			Pattern: regexp.MustCompile(r.Content),
		})
	}

	return &ruleList, nil
}

// ReportIllegal reports the user illegal behaviors
func (c *APIClient) ReportIllegal(detectResultList *[]api.DetectResult) error {

	data := make([]IllegalItem, len(*detectResultList))

	for i, r := range *detectResultList {
		data[i] = IllegalItem{
			ID:  r.RuleID,
			UID: r.UID,
		}
	}

	postData := &PostData{Data: data}
	path := "/mod_mu/users/detectlog"

	res, err := c.client.R().
		SetQueryParam("node_id", strconv.Itoa(c.NodeID)).
		SetBody(postData).
		SetResult(&Response{}).
		ForceContentType("application/json").
		Post(path)

	_, err = c.parseResponse(res, path, err)
	if err != nil {
		return err
	}

	return nil
}

// ParseUserListResponse parse the response for the given node info format
func (c *APIClient) ParseUserListResponse(userInfoResponse *[]UserResponse) (*[]api.UserInfo, error) {
	c.access.Lock()
	// Clear Last report log
	defer func() {
		c.LastReportOnline = make(map[int]int)
		c.access.Unlock()
	}()

	var speedLimit uint64 = 0
	var userList []api.UserInfo

	for _, user := range *userInfoResponse {
		if c.SpeedLimit > 0 {
			speedLimit = uint64((c.SpeedLimit * 1000000) / 8)
		} else {
			speedLimit = uint64((user.SpeedLimit * 1000000) / 8)
		}

		userList = append(userList, api.UserInfo{
			UID:        user.ID,
			UUID:       user.UUID,
			Passwd:     user.Passwd,
			SpeedLimit: speedLimit,
			Port:       user.Port,
			Method:     user.Method,
		})
	}

	return &userList, nil
}

// ParseSSPanelNodeInfo parse the response for the given node info format
func (c *APIClient) ParseSSPanelNodeInfo(nodeInfoResponse *NodeInfoResponse) (*api.NodeInfo, error) {
	var (
		speedLimit        uint64 = 0
		enableTLS         bool
		alterID           uint16 = 0
		transportProtocol string
	)
	// Check if custom_config is null
	if len(nodeInfoResponse.CustomConfig) == 0 {
		return nil, errors.New("custom_config is empty, disable custom config")
	}

	nodeConfig := new(CustomConfig)

	err := json.Unmarshal(nodeInfoResponse.CustomConfig, nodeConfig)
	if err != nil {
		return nil, fmt.Errorf("custom_config format error: %v", err)
	}

	if c.SpeedLimit > 0 {
		speedLimit = uint64((c.SpeedLimit * 1000000) / 8)
	} else {
		speedLimit = uint64((nodeInfoResponse.SpeedLimit * 1000000) / 8)
	}

	parsedPort, err := strconv.ParseInt(nodeConfig.OffsetPortNode, 10, 32)
	if err != nil {
		return nil, err
	}

	port := uint32(parsedPort)

	// Local NodeType wins when set (legacy deployments); "auto"
	// or empty resolves the protocol from the panel node sort.
	var nodeType string
	configured := c.configuredNodeType
	if !c.configuredSet {
		// Clients constructed without New() (tests) only set NodeType.
		configured = c.NodeType
	}
	if api.IsAutoNodeType(configured) {
		resolved, ok := api.NodeTypeFromSort(nodeInfoResponse.Sort)
		if !ok {
			return nil, fmt.Errorf("NodeType is auto but panel sort %d is unknown, only support sort 0-7 (shadowsocks, shadowsocks2022, trojan, vmess, vless, anytls, hysteria2, tuic); set NodeType in config.yml or fix the panel node type", nodeInfoResponse.Sort)
		}
		nodeType = resolved
	} else {
		nodeType = api.NormalizeNodeType(configured)
		if !api.IsSupportedNodeType(nodeType) {
			return nil, fmt.Errorf("unsupported node type: %s, only support: vmess, vless, trojan, shadowsocks, shadowsocks2022, hysteria2, tuic and anytls (or auto to resolve from panel sort)", configured)
		}
	}
	// Keep the resolved type so Describe()/logs report it.
	c.NodeType = nodeType

	security := strings.ToLower(strings.TrimSpace(nodeConfig.Security))
	network := strings.ToLower(strings.TrimSpace(nodeConfig.Network))

	switch nodeType {
	case api.NodeTypeShadowsocks, api.NodeTypeShadowsocks2022:
		transportProtocol = "tcp"
		security = "none"
	case api.NodeTypeVMess, api.NodeTypeVLESS:
		transportProtocol = network
		if transportProtocol == "" {
			transportProtocol = "tcp"
		}
		switch security {
		case "tls":
			enableTLS = true
		case "reality":
		default:
			security = "none"
		}
	case api.NodeTypeTrojan:
		switch security {
		case "reality", "none":
		default:
			security = "tls"
			enableTLS = true
		}
		transportProtocol = "tcp"
		if network != "" {
			transportProtocol = network
		}
	case api.NodeTypeHysteria2:
		transportProtocol = "hysteria"
		security = "tls"
		enableTLS = true
	case api.NodeTypeTUIC:
		transportProtocol = "tuic"
		security = "tls"
		enableTLS = true
	case api.NodeTypeAnyTLS:
		transportProtocol = network
		if transportProtocol == "" {
			transportProtocol = "tcp"
		}
		switch security {
		case "reality":
		case "none":
		default:
			security = "tls"
			enableTLS = true
		}
	}
	allowedSNI, err := api.NormalizeAllowedSNI(nodeConfig.AllowedSNI)
	if err != nil {
		// A malformed whitelist must not stop the node from
		// loading; keep it raw and let the inbound builder warn
		// and disable the guard for this node.
		log.Printf("custom_config %s; SNI guard will be disabled for this node", err)
		allowedSNI = nodeConfig.AllowedSNI
	}
	// Create GeneralNodeInfo
	nodeInfo := &api.NodeInfo{
		NodeType:             nodeType,
		NodeID:               c.NodeID,
		Port:                 port,
		SpeedLimit:           speedLimit,
		AlterID:              alterID,
		TransportProtocol:    transportProtocol,
		Host:                 nodeConfig.Host,
		Path:                 nodeConfig.Path,
		EnableTLS:            enableTLS,
		Security:             security,
		CipherMethod:         nodeConfig.Method,
		ServerKey:            nodeConfig.ServerKey,
		ServiceName:          nodeConfig.ServiceName,
		Header:               nodeConfig.Header,
		ALPN:                 nodeConfig.ALPN,
		AllowedSNI:           allowedSNI,
		TrustedXForwardedFor: nodeConfig.TrustedXForwardedFor,
		Flow:                 nodeConfig.Flow,
		Decryption:           nodeConfig.Decryption,
		RealityDest:          nodeConfig.RealityDest,
		RealityServerNames:   nodeConfig.RealityServerNames,
		RealityPrivateKey:    nodeConfig.RealityPrivateKey,
		RealityShortIDs:      nodeConfig.RealityShortIDs,
		RealityXver:          nodeConfig.RealityXver,
		RealityMldsa65Seed:   nodeConfig.RealityMldsa65Seed,
		UpMbps:               nodeConfig.UpMbps,
		DownMbps:             nodeConfig.DownMbps,
		Obfs:                 nodeConfig.Obfs,
		ObfsPassword:         nodeConfig.ObfsPassword,
		CongestionControl:    nodeConfig.CongestionControl,
		ZeroRTT:              nodeConfig.ZeroRTT,
		PaddingScheme:        nodeConfig.PaddingScheme,
	}
	if nodeConfig.EnableDNS != nil && nodeConfig.EnableDNS.Set {
		enableDNS := nodeConfig.EnableDNS.Value
		nodeInfo.EnableDNS = &enableDNS
	}
	if dnsType, ok := api.NormalizeDNSType(nodeConfig.DNSType); ok {
		nodeInfo.DNSType = dnsType
	} else {
		// Availability first: a bad dns_type must not stop the
		// node; ignore it and keep local behavior.
		log.Printf("custom_config dns_type %q is invalid (want AsIs/UseIP/UseIPv4/UseIPv6); ignoring", nodeConfig.DNSType)
	}
	if nodeConfig.CertConfig != nil {
		nodeInfo.CertConfig = &api.PanelCertConfig{
			CertMode:   strings.ToLower(strings.TrimSpace(nodeConfig.CertConfig.CertMode)),
			CertDomain: nodeConfig.CertConfig.CertDomain,
			CertFile:   nodeConfig.CertConfig.CertFile,
			KeyFile:    nodeConfig.CertConfig.KeyFile,
			Provider:   nodeConfig.CertConfig.Provider,
			Email:      nodeConfig.CertConfig.Email,
			DNSEnv:     nodeConfig.CertConfig.DNSEnv,
		}
	}
	return nodeInfo, nil
}
