package controller

import (
	"errors"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"

	_ "github.com/The-NeXT-Project/NeXT-Server/all"
	"github.com/The-NeXT-Project/NeXT-Server/api"
	"github.com/The-NeXT-Project/NeXT-Server/app/mydispatcher"
)

type fakeAPI struct {
	nodeInfo *api.NodeInfo
	nodeErr  error
	users    []api.UserInfo
	// ETag simulation: when etag is set and stored matches, the
	// panel answers 304 (NotModified) like SSPanel does.
	nodeETag, usersETag     string
	storedNode, storedUsers string
	// Traffic reporting: every attempt is recorded; trafficErr
	// makes it fail, trafficHook runs mid-report (race tests).
	trafficReports [][]api.UserTraffic
	trafficErr     error
	trafficHook    func()
}

func (f *fakeAPI) ResetETags() { f.storedNode, f.storedUsers = "", "" }

func (f *fakeAPI) GetNodeInfo() (*api.NodeInfo, error) {
	if f.nodeErr != nil {
		return nil, f.nodeErr
	}
	if f.nodeETag != "" && f.storedNode == f.nodeETag {
		return nil, api.ErrNodeNotModified
	}
	f.storedNode = f.nodeETag
	return f.nodeInfo, nil
}
func (f *fakeAPI) GetUserList() (*[]api.UserInfo, error) {
	if f.nodeErr != nil {
		return nil, f.nodeErr
	}
	if f.usersETag != "" && f.storedUsers == f.usersETag {
		return nil, api.ErrUserNotModified
	}
	f.storedUsers = f.usersETag
	// Return a copy like a real panel fetch: callers keep the
	// slice as their current user list, so later fake.users
	// changes must not alias into it.
	users := make([]api.UserInfo, len(f.users))
	copy(users, f.users)
	return &users, nil
}
func (f *fakeAPI) ReportNodeOnlineUsers(*[]api.OnlineUser) error { return nil }
func (f *fakeAPI) ReportUserTraffic(traffic *[]api.UserTraffic) error {
	report := make([]api.UserTraffic, len(*traffic))
	copy(report, *traffic)
	f.trafficReports = append(f.trafficReports, report)
	if f.trafficHook != nil {
		f.trafficHook()
	}
	return f.trafficErr
}
func (f *fakeAPI) Describe() api.ClientInfo {
	return api.ClientInfo{APIHost: "https://panel.example.com", NodeID: 12, NodeType: "auto"}
}
func (f *fakeAPI) GetNodeRule() (*[]api.DetectRule, error) {
	empty := []api.DetectRule{}
	return &empty, nil
}
func (f *fakeAPI) ReportIllegal(*[]api.DetectResult) error { return nil }
func (f *fakeAPI) Debug()                                  {}

func newTestController(t *testing.T, fake *fakeAPI) *Controller {
	t.Helper()
	dnsConfig, err := (&conf.DNSConfig{}).Build()
	if err != nil {
		t.Fatal(err)
	}
	routeConfig, err := (&conf.RouterConfig{}).Build()
	if err != nil {
		t.Fatal(err)
	}
	policyConfig, err := (&conf.PolicyConfig{Levels: map[uint32]*conf.Policy{0: {}}}).Build()
	if err != nil {
		t.Fatal(err)
	}
	server, err := core.New(&core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage((&conf.LogConfig{}).Build()),
			serial.ToTypedMessage(&mydispatcher.Config{}),
			serial.ToTypedMessage(&stats.Config{}),
			serial.ToTypedMessage(&proxyman.InboundConfig{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
			serial.ToTypedMessage(policyConfig),
			serial.ToTypedMessage(dnsConfig),
			serial.ToTypedMessage(routeConfig),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	cfg := &Config{
		ListenIP:       "127.0.0.1",
		SendIP:         "127.0.0.1",
		UpdatePeriodic: 3600,
		DisableGetRule: true,
	}
	c := New(server, fake, cfg, "sspanel-old")
	c.startAt = time.Now().Add(-2 * time.Hour)
	return c
}

func TestDisabledNodeStartDoesNotFail(t *testing.T) {
	for _, nodeErr := range []error{api.ErrNodeNotEnabled, api.ErrNodeNotFound, api.ErrNodeOutOfBandwidth} {
		fake := &fakeAPI{nodeErr: nodeErr}
		c := newTestController(t, fake)
		if err := c.Start(); err != nil {
			t.Fatalf("Start with %v: %v", nodeErr, err)
		}
		if c.nodeInfo != nil {
			t.Fatal("nodeInfo should stay nil while disabled")
		}
		// Monitors must not panic with nil nodeInfo.
		if err := c.nodeInfoMonitor(); err != nil {
			t.Fatal(err)
		}
		if err := c.userInfoMonitor(); err != nil {
			t.Fatal(err)
		}
		if err := c.certMonitor(); err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
	}
}

func TestDisabledNodeComesUpWhenEnabled(t *testing.T) {
	fake := &fakeAPI{nodeErr: api.ErrNodeNotEnabled}
	c := newTestController(t, fake)
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()

	// Panel re-enables the node.
	fake.nodeErr = nil
	fake.nodeInfo = &api.NodeInfo{
		NodeType: api.NodeTypeTrojan,
		NodeID:   12,
		Port:     19099,
		Security: "none",
	}
	fake.users = []api.UserInfo{{UID: 1, Email: "u@example.com", UUID: "11111111-2222-3333-4444-555555555555"}}
	if err := c.nodeInfoMonitor(); err != nil {
		t.Fatal(err)
	}
	if c.nodeInfo == nil || c.Tag == "" {
		t.Fatal("node should be up after re-enable")
	}
	if c.userList == nil || len(*c.userList) != 1 {
		t.Fatalf("users not loaded: %+v", c.userList)
	}

	// Panel disables it again: teardown, no panic, service alive.
	fake.nodeErr = api.ErrNodeNotEnabled
	if err := c.nodeInfoMonitor(); err != nil {
		t.Fatal(err)
	}
	if c.nodeInfo != nil || c.Tag != "" {
		t.Fatal("node should be offline after disable")
	}
	if err := c.userInfoMonitor(); err != nil {
		t.Fatal(err)
	}

	// And back up again.
	fake.nodeErr = nil
	if err := c.nodeInfoMonitor(); err != nil {
		t.Fatal(err)
	}
	if c.nodeInfo == nil {
		t.Fatal("node should recover after second enable")
	}
}

func TestRealErrorStillFailsStart(t *testing.T) {
	fake := &fakeAPI{nodeErr: errors.New("connection refused")}
	c := newTestController(t, fake)
	if err := c.Start(); err == nil {
		t.Fatal("real errors must not be masked")
	}
}

// Regression: hide -> show with unchanged ETags must restore users
// without restart. Previously bringUpNode got ErrUserNotModified
// and left the inbound serving with zero users.
func TestHideShowRestoresUsersWithSameETags(t *testing.T) {
	fake := &fakeAPI{
		nodeInfo:  &api.NodeInfo{NodeType: api.NodeTypeShadowsocks, NodeID: 12, Port: 19101, CipherMethod: "aes-128-gcm"},
		users:     []api.UserInfo{{UID: 1, Email: "u@example.com", UUID: "11111111-2222-3333-4444-555555555555", Passwd: "pw", Method: "aes-128-gcm"}},
		nodeETag:  "node-v1",
		usersETag: "users-v1",
	}
	c := newTestController(t, fake)
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if len(*c.userList) != 1 {
		t.Fatalf("users not loaded at start: %+v", c.userList)
	}

	// Hide in panel, then show again; ETags do not change.
	fake.nodeErr = api.ErrNodeNotEnabled
	if err := c.nodeInfoMonitor(); err != nil {
		t.Fatal(err)
	}
	if c.nodeInfo != nil {
		t.Fatal("node should be offline while hidden")
	}
	fake.nodeErr = nil
	if err := c.nodeInfoMonitor(); err != nil {
		t.Fatal(err)
	}
	if c.nodeInfo == nil || c.Tag == "" {
		t.Fatal("node should be back up after show")
	}
	if c.userList == nil || len(*c.userList) != 1 {
		t.Fatalf("users not restored after hide/show: %+v", c.userList)
	}
	// Next cycles with 304s must keep users.
	if err := c.nodeInfoMonitor(); err != nil {
		t.Fatal(err)
	}
	if len(*c.userList) != 1 {
		t.Fatalf("users lost on NotModified cycle: %+v", c.userList)
	}
}

// Regression: deployed while hidden, ETag already cached; showing
// the node must force a full fetch instead of 304-forever.
func TestDeployedWhileHiddenRecoversOnShow(t *testing.T) {
	fake := &fakeAPI{
		nodeErr:     api.ErrNodeNotEnabled,
		nodeInfo:    &api.NodeInfo{NodeType: api.NodeTypeTrojan, NodeID: 12, Port: 19102, Security: "none"},
		users:       []api.UserInfo{{UID: 1, Email: "u@example.com", UUID: "11111111-2222-3333-4444-555555555555"}},
		nodeETag:    "node-v1",
		usersETag:   "users-v1",
		storedNode:  "node-v1",
		storedUsers: "users-v1",
	}
	c := newTestController(t, fake)
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()

	fake.nodeErr = nil
	if err := c.nodeInfoMonitor(); err != nil {
		t.Fatal(err)
	}
	if c.nodeInfo == nil {
		t.Fatal("node should come up after show")
	}
	if c.userList == nil || len(*c.userList) != 1 {
		t.Fatalf("users not loaded after show: %+v", c.userList)
	}
}
