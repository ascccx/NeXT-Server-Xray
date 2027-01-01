package controller

import (
	"errors"
	"testing"

	"github.com/The-NeXT-Project/NeXT-Server/api"
)

// Regression tests for traffic under-reporting: counters are keyed
// by node tag + user, and the periodic report only walks the
// current user list under the current tag. Deleting a user, hiding
// the node, or changing the tag (protocol/port) used to orphan
// unreported counters; resetTraffic's Set(0) also wiped traffic
// that arrived between reading and reporting.

func trafficUsers() []api.UserInfo {
	return []api.UserInfo{
		{UID: 1, Email: "u1@example.com", UUID: "11111111-2222-3333-4444-555555555555"},
		{UID: 2, Email: "u2@example.com", UUID: "22222222-3333-4444-5555-666666666666"},
	}
}

func startTrafficNode(t *testing.T, fake *fakeAPI) *Controller {
	t.Helper()
	c := newTestController(t, fake)
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if c.nodeInfo == nil || c.Tag == "" {
		t.Fatal("node should be up")
	}
	return c
}

func newTrafficFake(port uint32) *fakeAPI {
	return &fakeAPI{
		nodeInfo: &api.NodeInfo{NodeType: api.NodeTypeTrojan, NodeID: 12, Port: port, Security: "none"},
		users:    trafficUsers(),
	}
}

// seedTraffic registers the user's counters under tag (as the
// dispatcher would on first byte) and adds up/down bytes.
func seedTraffic(t *testing.T, c *Controller, tag string, user api.UserInfo, up, down int64) {
	t.Helper()
	email := buildUserTagFor(tag, &user)
	upCounter, err := c.stm.GetOrRegisterCounter("user>>>" + email + ">>>traffic>>>uplink")
	if err != nil {
		t.Fatal(err)
	}
	downCounter, err := c.stm.GetOrRegisterCounter("user>>>" + email + ">>>traffic>>>downlink")
	if err != nil {
		t.Fatal(err)
	}
	upCounter.Add(up)
	downCounter.Add(down)
}

func counterValues(t *testing.T, c *Controller, tag string, user api.UserInfo) (int64, int64) {
	t.Helper()
	up, down, _, _ := c.getTraffic(buildUserTagFor(tag, &user))
	// getTraffic hides zero/negative; read raw values too so a
	// negative leftover cannot pass unnoticed.
	email := buildUserTagFor(tag, &user)
	if counter := c.stm.GetCounter("user>>>" + email + ">>>traffic>>>uplink"); counter != nil && counter.Value() < 0 {
		t.Fatalf("uplink counter negative: %d", counter.Value())
	}
	if counter := c.stm.GetCounter("user>>>" + email + ">>>traffic>>>downlink"); counter != nil && counter.Value() < 0 {
		t.Fatalf("downlink counter negative: %d", counter.Value())
	}
	return up, down
}

func requireReport(t *testing.T, fake *fakeAPI, want []api.UserTraffic) {
	t.Helper()
	if len(fake.trafficReports) != 1 {
		t.Fatalf("traffic reports = %d, want 1: %+v", len(fake.trafficReports), fake.trafficReports)
	}
	got := fake.trafficReports[0]
	if len(got) != len(want) {
		t.Fatalf("reported users = %+v, want %+v", got, want)
	}
	byUID := make(map[int]api.UserTraffic, len(got))
	for _, entry := range got {
		byUID[entry.UID] = entry
	}
	for _, entry := range want {
		if byUID[entry.UID] != entry {
			t.Fatalf("reported[%d] = %+v, want %+v (all: %+v)", entry.UID, byUID[entry.UID], entry, got)
		}
	}
}

func TestDeletedUserTrafficFlushedBeforeRemoval(t *testing.T) {
	fake := newTrafficFake(19111)
	c := startTrafficNode(t, fake)
	users := trafficUsers()
	seedTraffic(t, c, c.Tag, users[0], 100, 200)
	seedTraffic(t, c, c.Tag, users[1], 300, 400)

	// Panel deletes user 1.
	fake.users = []api.UserInfo{users[1]}
	if err := c.nodeInfoMonitor(); err != nil {
		t.Fatal(err)
	}

	requireReport(t, fake, []api.UserTraffic{
		{UID: 1, Email: users[0].Email, Upload: 100, Download: 200},
	})
	if up, down := counterValues(t, c, c.Tag, users[0]); up != 0 || down != 0 {
		t.Fatalf("deleted user counters = %d/%d, want 0/0", up, down)
	}
	// Surviving user's traffic is untouched, still pending the
	// periodic report.
	if up, down := counterValues(t, c, c.Tag, users[1]); up != 300 || down != 400 {
		t.Fatalf("surviving user counters = %d/%d, want 300/400", up, down)
	}
	if len(*c.userList) != 1 || (*c.userList)[0].UID != 2 {
		t.Fatalf("userList = %+v, want only UID 2", *c.userList)
	}
}

func TestHiddenNodeTrafficFlushedBeforeTeardown(t *testing.T) {
	fake := newTrafficFake(19112)
	c := startTrafficNode(t, fake)
	users := trafficUsers()
	oldTag := c.Tag
	seedTraffic(t, c, oldTag, users[0], 100, 200)
	seedTraffic(t, c, oldTag, users[1], 300, 400)

	// Panel hides the node.
	fake.nodeErr = api.ErrNodeNotEnabled
	if err := c.nodeInfoMonitor(); err != nil {
		t.Fatal(err)
	}

	requireReport(t, fake, []api.UserTraffic{
		{UID: 1, Email: users[0].Email, Upload: 100, Download: 200},
		{UID: 2, Email: users[1].Email, Upload: 300, Download: 400},
	})
	for _, user := range users {
		if up, down := counterValues(t, c, oldTag, user); up != 0 || down != 0 {
			t.Fatalf("user %d counters after hide = %d/%d, want 0/0", user.UID, up, down)
		}
	}
	if c.nodeInfo != nil || c.Tag != "" || len(*c.userList) != 0 {
		t.Fatal("node should be offline with users cleared after hide")
	}
}

func TestTagChangeTrafficFlushedBeforeRebuild(t *testing.T) {
	fake := newTrafficFake(19113)
	c := startTrafficNode(t, fake)
	users := trafficUsers()
	oldTag := c.Tag
	seedTraffic(t, c, oldTag, users[0], 100, 200)
	seedTraffic(t, c, oldTag, users[1], 300, 400)

	// Panel changes the port: node tag changes, inbound rebuilds.
	fake.nodeInfo = &api.NodeInfo{NodeType: api.NodeTypeTrojan, NodeID: 12, Port: 19114, Security: "none"}
	if err := c.nodeInfoMonitor(); err != nil {
		t.Fatal(err)
	}

	requireReport(t, fake, []api.UserTraffic{
		{UID: 1, Email: users[0].Email, Upload: 100, Download: 200},
		{UID: 2, Email: users[1].Email, Upload: 300, Download: 400},
	})
	for _, user := range users {
		if up, down := counterValues(t, c, oldTag, user); up != 0 || down != 0 {
			t.Fatalf("user %d old-tag counters = %d/%d, want 0/0", user.UID, up, down)
		}
	}
	if c.Tag == oldTag || c.nodeInfo == nil || c.nodeInfo.Port != 19114 {
		t.Fatalf("node should be rebuilt on new tag/port, Tag=%q nodeInfo=%+v", c.Tag, c.nodeInfo)
	}
	if len(*c.userList) != 2 {
		t.Fatalf("users lost on tag change: %+v", *c.userList)
	}
}

func TestProtocolChangeTrafficFlushedBeforeRebuild(t *testing.T) {
	fake := newTrafficFake(19115)
	c := startTrafficNode(t, fake)
	users := trafficUsers()
	oldTag := c.Tag
	seedTraffic(t, c, oldTag, users[0], 111, 222)

	// Panel changes protocol trojan -> vless on the same port:
	// tag still changes (it embeds the node type).
	fake.nodeInfo = &api.NodeInfo{NodeType: api.NodeTypeVLESS, NodeID: 12, Port: 19115, Security: "none"}
	if err := c.nodeInfoMonitor(); err != nil {
		t.Fatal(err)
	}

	requireReport(t, fake, []api.UserTraffic{
		{UID: 1, Email: users[0].Email, Upload: 111, Download: 222},
	})
	if up, down := counterValues(t, c, oldTag, users[0]); up != 0 || down != 0 {
		t.Fatalf("old-tag counters = %d/%d, want 0/0", up, down)
	}
	if c.Tag == oldTag {
		t.Fatal("tag should change with protocol")
	}
}

// Traffic arriving while the report is in flight (between reading
// the counters and the panel accepting) must survive the reset:
// reset subtracts the reported amount instead of Set(0).
func TestResetTrafficKeepsInFlightTraffic(t *testing.T) {
	fake := newTrafficFake(19116)
	c := startTrafficNode(t, fake)
	users := trafficUsers()
	seedTraffic(t, c, c.Tag, users[0], 100, 200)
	fake.trafficHook = func() {
		seedTraffic(t, c, c.Tag, users[0], 7, 9)
	}

	if err := c.flushTraffic(users[:1], c.Tag); err != nil {
		t.Fatal(err)
	}

	requireReport(t, fake, []api.UserTraffic{
		{UID: 1, Email: users[0].Email, Upload: 100, Download: 200},
	})
	if up, down := counterValues(t, c, c.Tag, users[0]); up != 7 || down != 9 {
		t.Fatalf("counters after flush = %d/%d, want in-flight 7/9", up, down)
	}
}

// Same race through the periodic report path.
func TestPeriodicReportKeepsInFlightTraffic(t *testing.T) {
	fake := newTrafficFake(19117)
	c := startTrafficNode(t, fake)
	users := trafficUsers()
	seedTraffic(t, c, c.Tag, users[0], 100, 200)
	fake.trafficHook = func() {
		seedTraffic(t, c, c.Tag, users[0], 7, 9)
	}

	if err := c.userInfoMonitor(); err != nil {
		t.Fatal(err)
	}

	requireReport(t, fake, []api.UserTraffic{
		{UID: 1, Email: users[0].Email, Upload: 100, Download: 200},
	})
	if up, down := counterValues(t, c, c.Tag, users[0]); up != 7 || down != 9 {
		t.Fatalf("counters after periodic report = %d/%d, want in-flight 7/9", up, down)
	}
}

// A failed flush must not clear counters and must not block the
// hide/delete flow (availability first).
func TestFlushFailureKeepsCountersAndDoesNotBlockHide(t *testing.T) {
	fake := newTrafficFake(19118)
	c := startTrafficNode(t, fake)
	users := trafficUsers()
	oldTag := c.Tag
	seedTraffic(t, c, oldTag, users[0], 100, 200)
	fake.trafficErr = errors.New("panel unreachable")

	fake.nodeErr = api.ErrNodeNotEnabled
	if err := c.nodeInfoMonitor(); err != nil {
		t.Fatal(err)
	}
	if c.nodeInfo != nil || c.Tag != "" {
		t.Fatal("hide must proceed despite flush failure")
	}
	if up, down := counterValues(t, c, oldTag, users[0]); up != 100 || down != 200 {
		t.Fatalf("counters after failed flush = %d/%d, want kept 100/200", up, down)
	}
}

func TestFlushFailureKeepsCountersAndDoesNotBlockDelete(t *testing.T) {
	fake := newTrafficFake(19119)
	c := startTrafficNode(t, fake)
	users := trafficUsers()
	seedTraffic(t, c, c.Tag, users[0], 100, 200)
	fake.trafficErr = errors.New("panel unreachable")

	fake.users = []api.UserInfo{users[1]}
	if err := c.nodeInfoMonitor(); err != nil {
		t.Fatal(err)
	}
	if len(*c.userList) != 1 || (*c.userList)[0].UID != 2 {
		t.Fatalf("delete must proceed despite flush failure, userList = %+v", *c.userList)
	}
	if up, down := counterValues(t, c, c.Tag, users[0]); up != 100 || down != 200 {
		t.Fatalf("counters after failed flush = %d/%d, want kept 100/200", up, down)
	}
}

func TestFlushTrafficNoTrafficNoReport(t *testing.T) {
	fake := newTrafficFake(19120)
	c := startTrafficNode(t, fake)
	if err := c.flushTraffic(trafficUsers(), c.Tag); err != nil {
		t.Fatal(err)
	}
	if err := c.flushTraffic(nil, c.Tag); err != nil {
		t.Fatal(err)
	}
	if err := c.flushTraffic(trafficUsers(), ""); err != nil {
		t.Fatal(err)
	}
	if len(fake.trafficReports) != 0 {
		t.Fatalf("no traffic must not report, got %+v", fake.trafficReports)
	}
}
