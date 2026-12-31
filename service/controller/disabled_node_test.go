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
}

func (f *fakeAPI) GetNodeInfo() (*api.NodeInfo, error) {
	if f.nodeErr != nil {
		return nil, f.nodeErr
	}
	return f.nodeInfo, nil
}
func (f *fakeAPI) GetUserList() (*[]api.UserInfo, error) {
	if f.nodeErr != nil {
		return nil, f.nodeErr
	}
	return &f.users, nil
}
func (f *fakeAPI) ReportNodeOnlineUsers(*[]api.OnlineUser) error { return nil }
func (f *fakeAPI) ReportUserTraffic(*[]api.UserTraffic) error    { return nil }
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
