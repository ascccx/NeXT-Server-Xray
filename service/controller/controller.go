package controller

import (
	"context"
	"errors"
	"fmt"
	"log"
	"reflect"
	"time"

	"github.com/xtls/xray-core/proxy"

	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/features/stats"

	"github.com/The-NeXT-Project/NeXT-Server/api"
	"github.com/The-NeXT-Project/NeXT-Server/app/mydispatcher"
	"github.com/The-NeXT-Project/NeXT-Server/common/mylego"
)

type LimitInfo struct {
	end               int64
	currentSpeedLimit int
	originSpeedLimit  uint64
}

type Controller struct {
	server       *core.Instance
	config       *Config
	clientInfo   api.ClientInfo
	apiClient    api.API
	nodeInfo     *api.NodeInfo
	Tag          string
	userList     *[]api.UserInfo
	tasks        []periodicTask
	limitedUsers map[api.UserInfo]LimitInfo
	warnedUsers  map[api.UserInfo]int
	panelType    string
	ibm          inbound.Manager
	obm          outbound.Manager
	stm          stats.Manager
	dispatcher   *mydispatcher.DefaultDispatcher
	startAt      time.Time
}

type periodicTask struct {
	tag string
	*task.Periodic
}

// New return a Controller service with default parameters.
func New(server *core.Instance, api api.API, config *Config, panelType string) *Controller {
	controller := &Controller{
		server:     server,
		config:     config,
		apiClient:  api,
		panelType:  panelType,
		ibm:        server.GetFeature(inbound.ManagerType()).(inbound.Manager),
		obm:        server.GetFeature(outbound.ManagerType()).(outbound.Manager),
		stm:        server.GetFeature(stats.ManagerType()).(stats.Manager),
		dispatcher: server.GetFeature(routing.DispatcherType()).(*mydispatcher.DefaultDispatcher),
		startAt:    time.Now(),
	}

	return controller
}

// isNodeUnavailable reports panel states where the node exists in
// local config but must not serve: hidden/disabled, deleted, or out
// of bandwidth. These must never take the whole service down; the
// node waits in periodic monitors and comes up when re-enabled.
// resetETags forces the next panel sync to fetch full node/user
// data instead of trusting ETags. Required across hide/show
// transitions: while hidden the user list ETag does not change,
// so re-enabling would otherwise get 304 forever and the inbound
// would serve with no users (SS "failed to match an user").
func (c *Controller) resetETags() {
	if r, ok := c.apiClient.(interface{ ResetETags() }); ok {
		r.ResetETags()
	}
}

func isNodeUnavailable(err error) bool {
	return errors.Is(err, api.ErrNodeNotEnabled) ||
		errors.Is(err, api.ErrNodeNotFound) ||
		errors.Is(err, api.ErrNodeOutOfBandwidth)
}

// Start implement the Start() function of the service interface
func (c *Controller) Start() error {
	c.clientInfo = c.apiClient.Describe()
	if c.config.AutoSpeedLimitConfig == nil {
		c.config.AutoSpeedLimitConfig = &AutoSpeedLimitConfig{0, 0, 0, 0}
	}
	if c.config.AutoSpeedLimitConfig.Limit > 0 {
		c.limitedUsers = make(map[api.UserInfo]LimitInfo)
		c.warnedUsers = make(map[api.UserInfo]int)
	}
	empty := []api.UserInfo{}
	c.userList = &empty
	newNodeInfo, err := c.apiClient.GetNodeInfo()
	if err != nil {
		if isNodeUnavailable(err) {
			c.resetETags()
			log.Printf("%s node unavailable at startup (%s); waiting for panel to enable it", c.logPrefix(), err)
			c.startTasks()
			return nil
		}
		return err
	}
	if err := c.bringUpNode(newNodeInfo); err != nil {
		return err
	}
	c.startTasks()
	return nil
}

// bringUpNode creates inbound/outbound, users, limiter and rules for
// a node that just became available (startup or re-enabled).
func (c *Controller) bringUpNode(newNodeInfo *api.NodeInfo) error {
	if newNodeInfo.Port == 0 {
		return errors.New("server port must > 0")
	}
	c.nodeInfo = newNodeInfo
	c.clientInfo = c.apiClient.Describe()
	c.Tag = c.buildNodeTag()
	if err := c.addNewTag(newNodeInfo); err != nil {
		c.nodeInfo = nil
		c.Tag = ""
		return err
	}
	userInfo, err := c.apiClient.GetUserList()
	if errors.Is(err, api.ErrUserNotModified) {
		// ETag survived a hide/show cycle; force a full fetch.
		c.resetETags()
		userInfo, err = c.apiClient.GetUserList()
	}
	if err != nil {
		_ = c.removeOldTag(c.Tag)
		c.nodeInfo = nil
		c.Tag = ""
		empty := []api.UserInfo{}
		c.userList = &empty
		if isNodeUnavailable(err) {
			c.resetETags()
			log.Printf("%s node unavailable while starting (%s); waiting", c.logPrefix(), err)
			return nil
		}
		return err
	}
	c.userList = userInfo
	if err := c.addNewUser(userInfo, newNodeInfo); err != nil {
		_ = c.removeOldTag(c.Tag)
		c.nodeInfo = nil
		c.Tag = ""
		empty := []api.UserInfo{}
		c.userList = &empty
		return err
	}
	if err := c.AddInboundLimiter(c.Tag, newNodeInfo.SpeedLimit, userInfo); err != nil {
		log.Print(err)
	}
	if !c.config.DisableGetRule {
		if ruleList, err := c.apiClient.GetNodeRule(); err != nil {
			log.Printf("Get rule list filed: %s", err)
		} else if len(*ruleList) > 0 {
			if err := c.UpdateRule(c.Tag, *ruleList); err != nil {
				log.Print(err)
			}
		}
	}
	return nil
}

// tearDownNode removes inbound/outbound/limiter and clears users when
// the panel disables/hides the node; monitors keep running.
func (c *Controller) tearDownNode(reason error) {
	c.resetETags()
	// Flush unreported traffic before userList/Tag are cleared:
	// the periodic report only walks the current user list under
	// the current tag, so counters left behind here would never
	// be reported. Availability first: a failed flush is logged
	// and teardown continues; counters keep their values.
	if c.Tag != "" && c.userList != nil && len(*c.userList) > 0 {
		if err := c.flushTraffic(*c.userList, c.Tag); err != nil {
			log.Printf("%s flush traffic before teardown failed (continuing): %s", c.logPrefix(), err)
		}
	}
	if c.nodeInfo == nil {
		return
	}
	log.Printf("%s node unavailable (%s); taking node offline, service keeps running", c.logPrefix(), reason)
	if c.Tag != "" {
		if err := c.removeOldTag(c.Tag); err != nil {
			log.Print(err)
		}
		if err := c.DeleteInboundLimiter(c.Tag); err != nil {
			log.Print(err)
		}
	}
	c.nodeInfo = nil
	c.Tag = ""
	empty := []api.UserInfo{}
	c.userList = &empty
}

func (c *Controller) startTasks() {
	c.tasks = append(c.tasks,
		periodicTask{
			tag: "node monitor",
			Periodic: &task.Periodic{
				Interval: time.Duration(c.config.UpdatePeriodic) * time.Second,
				Execute:  c.nodeInfoMonitor,
			}},
		periodicTask{
			tag: "user monitor",
			Periodic: &task.Periodic{
				Interval: time.Duration(c.config.UpdatePeriodic) * time.Second,
				Execute:  c.userInfoMonitor,
			}},
	)
	c.tasks = append(c.tasks, periodicTask{
		tag: "cert monitor",
		Periodic: &task.Periodic{
			Interval: time.Duration(c.config.UpdatePeriodic) * time.Second * 60,
			Execute:  c.certMonitor,
		}})
	for i := range c.tasks {
		log.Printf("%s Start %s periodic task", c.logPrefix(), c.tasks[i].tag)
		go c.tasks[i].Start()
	}
}

// Close implement the Close() function of the service interface
func (c *Controller) Close() error {
	for i := range c.tasks {
		if c.tasks[i].Periodic != nil {
			if err := c.tasks[i].Periodic.Close(); err != nil {
				log.Panicf("%s %s periodic task close failed: %s", c.logPrefix(), c.tasks[i].tag, err)
			}
		}
	}

	return nil
}

func (c *Controller) nodeInfoMonitor() (err error) {
	if time.Since(c.startAt) < time.Duration(c.config.UpdatePeriodic)*time.Second {
		return nil
	}
	var nodeInfoChanged = true
	newNodeInfo, err := c.apiClient.GetNodeInfo()
	if err != nil {
		switch {
		case isNodeUnavailable(err):
			c.tearDownNode(err)
			return nil
		case errors.Is(err, api.ErrNodeNotModified):
			if c.nodeInfo == nil {
				// Deployed while hidden: ETag may match even
				// though we never loaded the node. Force full
				// fetch; if still unavailable, wait quietly.
				c.resetETags()
				newNodeInfo, err = c.apiClient.GetNodeInfo()
				if err != nil {
					if isNodeUnavailable(err) {
						c.resetETags()
					} else if !errors.Is(err, api.ErrNodeNotModified) {
						log.Print(err)
					}
					return nil
				}
				break
			}
			nodeInfoChanged = false
			newNodeInfo = c.nodeInfo
		default:
			log.Print(err)
			return nil
		}
	}
	if c.nodeInfo == nil {
		if err := c.bringUpNode(newNodeInfo); err != nil {
			log.Print(err)
		}
		return nil
	}

	if newNodeInfo.Port == 0 {
		return errors.New("server port must > 0")
	}
	// Update User
	var usersChanged = true
	newUserInfo, err := c.apiClient.GetUserList()
	if err != nil {
		switch {
		case isNodeUnavailable(err):
			c.tearDownNode(err)
			return nil
		case errors.Is(err, api.ErrUserNotModified):
			usersChanged = false
			newUserInfo = c.userList
		default:
			log.Print(err)
			return nil
		}
	}
	// If nodeInfo changed
	if nodeInfoChanged {
		if !reflect.DeepEqual(c.nodeInfo, newNodeInfo) {
			// Remove old tag
			oldTag := c.Tag
			// A protocol/port change changes the node tag, and
			// user counters are keyed by tag: flush the old
			// tag's traffic before rebuilding, or it is orphaned
			// (the report loop only walks the current tag). A
			// failed flush is logged and the rebuild continues.
			if newTag := c.buildNodeTagFor(newNodeInfo); newTag != oldTag && c.userList != nil && len(*c.userList) > 0 {
				if err := c.flushTraffic(*c.userList, oldTag); err != nil {
					log.Printf("%s flush traffic before tag change failed (continuing): %s", c.logPrefix(), err)
				}
			}
			err := c.removeOldTag(oldTag)
			if err != nil {
				log.Print(err)
				return nil
			}
			// Add new tag
			c.nodeInfo = newNodeInfo
			c.clientInfo = c.apiClient.Describe()
			c.Tag = c.buildNodeTag()
			err = c.addNewTag(newNodeInfo)
			if err != nil {
				log.Print(err)
				return nil
			}
			nodeInfoChanged = true
			// Remove Old limiter
			if err = c.DeleteInboundLimiter(oldTag); err != nil {
				log.Print(err)
				return nil
			}
		} else {
			nodeInfoChanged = false
		}
	}
	// Check Rule
	if !c.config.DisableGetRule {
		if ruleList, err := c.apiClient.GetNodeRule(); err != nil {
			if !errors.Is(err, api.ErrRuleNotModified) {
				log.Printf("Get rule list filed: %s", err)
			}
		} else if len(*ruleList) > 0 {
			if err := c.UpdateRule(c.Tag, *ruleList); err != nil {
				log.Print(err)
			}
		}
	}

	if nodeInfoChanged {
		err = c.addNewUser(newUserInfo, newNodeInfo)
		if err != nil {
			log.Print(err)
			return nil
		}
		// Add Limiter
		if err := c.AddInboundLimiter(c.Tag, newNodeInfo.SpeedLimit, newUserInfo); err != nil {
			log.Print(err)
			return nil
		}

	} else {
		var deleted, added []api.UserInfo

		if usersChanged {
			deleted, added = compareUserList(c.userList, newUserInfo)

			if len(deleted) > 0 {
				// Flush deleted users' traffic before removal:
				// once they leave userList the report loop never
				// visits their counters again. A failed flush is
				// logged and removal continues (availability
				// first); counters keep their values.
				if err := c.flushTraffic(deleted, c.Tag); err != nil {
					log.Printf("%s flush traffic for deleted users failed (continuing): %s", c.logPrefix(), err)
				}
				deletedEmail := make([]string, len(deleted))
				for i := range deleted {
					deletedEmail[i] = buildUserTagFor(c.Tag, &deleted[i])
				}
				err := c.removeUsers(deletedEmail, c.Tag)
				if err != nil {
					log.Print(err)
				}
			}

			if len(added) > 0 {
				err = c.addNewUser(&added, c.nodeInfo)
				if err != nil {
					log.Print(err)
				}
				// Update Limiter
				if err := c.UpdateInboundLimiter(c.Tag, &added); err != nil {
					log.Print(err)
				}
			}
		}

		log.Printf("%s %d user deleted, %d user added", c.logPrefix(), len(deleted), len(added))
	}

	c.userList = newUserInfo

	return nil
}

func (c *Controller) removeOldTag(oldTag string) (err error) {
	err = c.removeInbound(oldTag)
	if err != nil {
		return err
	}

	err = c.removeOutbound(oldTag)
	if err != nil {
		return err
	}

	return nil
}

func (c *Controller) addNewTag(newNodeInfo *api.NodeInfo) (err error) {
	inboundConfig, err := InboundBuilder(c.config, newNodeInfo, c.Tag)
	if err != nil {
		return err
	}

	err = c.addInbound(inboundConfig)
	if err != nil {

		return err
	}

	outBoundConfig, err := OutboundBuilder(c.config, newNodeInfo, c.Tag)
	if err != nil {

		return err
	}

	err = c.addOutbound(outBoundConfig)
	if err != nil {

		return err
	}

	return nil
}

func (c *Controller) addNewUser(userInfo *[]api.UserInfo, nodeInfo *api.NodeInfo) (err error) {
	users := make([]*protocol.User, 0)

	switch api.NormalizeNodeType(nodeInfo.NodeType) {
	case api.NodeTypeVMess:
		users = c.buildVmessUser(userInfo)
	case api.NodeTypeVLESS:
		users = c.buildVlessUser(userInfo, nodeInfo.Flow)
	case api.NodeTypeTrojan:
		users = c.buildTrojanUser(userInfo)
	case api.NodeTypeShadowsocks:
		users = c.buildSSUser(userInfo)
	case api.NodeTypeShadowsocks2022:
		users = c.buildSS2022User(userInfo)
	case api.NodeTypeHysteria2:
		users = c.buildHysteria2User(userInfo)
	case api.NodeTypeTUIC:
		users = c.buildTuicUser(userInfo)
	case api.NodeTypeAnyTLS:
		users = c.buildAnyTLSUser(userInfo)
	default:
		return fmt.Errorf("unsupported node type: %s", nodeInfo.NodeType)
	}

	err = c.addUsers(users, c.Tag)
	if err != nil {
		return err
	}
	log.Printf("%s Added %d new users", c.logPrefix(), len(*userInfo))

	return nil
}

func compareUserList(old, new *[]api.UserInfo) (deleted, added []api.UserInfo) {
	if old == nil {
		old = &[]api.UserInfo{}
	}
	if new == nil {
		new = &[]api.UserInfo{}
	}
	mSrc := make(map[api.UserInfo]byte) // 按源数组建索引
	mAll := make(map[api.UserInfo]byte) // 源+目所有元素建索引

	var set []api.UserInfo // 交集
	// 1.源数组建立map
	for _, v := range *old {
		mSrc[v] = 0
		mAll[v] = 0
	}
	// 2.目数组中，存不进去，即重复元素，所有存不进去的集合就是并集
	for _, v := range *new {
		l := len(mAll)
		mAll[v] = 1
		if l != len(mAll) { // 长度变化，即可以存
			l = len(mAll)
		} else { // 存不了，进并集
			set = append(set, v)
		}
	}
	// 3.遍历交集，在并集中找，找到就从并集中删，删完后就是补集（即并-交=所有变化的元素）
	for _, v := range set {
		delete(mAll, v)
	}
	// 4.此时，mall是补集，所有元素去源中找，找到就是删除的，找不到的必定能在目数组中找到，即新加的
	for v := range mAll {
		_, exist := mSrc[v]
		if exist {
			deleted = append(deleted, v)
		} else {
			added = append(added, v)
		}
	}

	return deleted, added
}

func limitUser(c *Controller, user api.UserInfo, silentUsers *[]api.UserInfo) {
	c.limitedUsers[user] = LimitInfo{
		end:               time.Now().Unix() + int64(c.config.AutoSpeedLimitConfig.LimitDuration*60),
		currentSpeedLimit: c.config.AutoSpeedLimitConfig.LimitSpeed,
		originSpeedLimit:  user.SpeedLimit,
	}

	log.Printf("Limit User: %s Speed: %d End: %s", c.buildUserTag(&user), c.config.AutoSpeedLimitConfig.LimitSpeed, time.Unix(c.limitedUsers[user].end, 0).Format("01-02 15:04:05"))
	user.SpeedLimit = uint64((c.config.AutoSpeedLimitConfig.LimitSpeed * 1000000) / 8)
	*silentUsers = append(*silentUsers, user)
}

func (c *Controller) userInfoMonitor() (err error) {
	if c.nodeInfo == nil || c.userList == nil {
		return nil
	}
	// delay to start
	if time.Since(c.startAt) < time.Duration(c.config.UpdatePeriodic)*time.Second {
		return nil
	}
	// Unlock users
	if c.config.AutoSpeedLimitConfig.Limit > 0 && len(c.limitedUsers) > 0 {
		log.Printf("%s Limited users:", c.logPrefix())
		toReleaseUsers := make([]api.UserInfo, 0)

		for user, limitInfo := range c.limitedUsers {
			if time.Now().Unix() > limitInfo.end {
				user.SpeedLimit = limitInfo.originSpeedLimit
				toReleaseUsers = append(toReleaseUsers, user)
				log.Printf("User: %s Speed: %d End: nil (Unlimit)", c.buildUserTag(&user), user.SpeedLimit)
				delete(c.limitedUsers, user)
			} else {
				log.Printf("User: %s Speed: %d End: %s", c.buildUserTag(&user), limitInfo.currentSpeedLimit, time.Unix(c.limitedUsers[user].end, 0).Format("01-02 15:04:05"))
			}
		}

		if len(toReleaseUsers) > 0 {
			if err := c.UpdateInboundLimiter(c.Tag, &toReleaseUsers); err != nil {
				log.Print(err)
			}
		}
	}
	// Get User traffic
	AutoSpeedLimit := int64(c.config.AutoSpeedLimitConfig.Limit)
	UpdatePeriodic := int64(c.config.UpdatePeriodic)
	limitedUsers := make([]api.UserInfo, 0)

	readings := c.collectTraffic(*c.userList, c.Tag)
	for _, reading := range readings {
		user, up, down := reading.user, reading.up, reading.down
		if up > 0 || down > 0 {
			// Over speed users
			if AutoSpeedLimit > 0 {
				if down > AutoSpeedLimit*1000000*UpdatePeriodic/8 || up > AutoSpeedLimit*1000000*UpdatePeriodic/8 {
					if _, ok := c.limitedUsers[user]; !ok {
						if c.config.AutoSpeedLimitConfig.WarnTimes == 0 {
							limitUser(c, user, &limitedUsers)
						} else {
							c.warnedUsers[user] += 1
							if c.warnedUsers[user] > c.config.AutoSpeedLimitConfig.WarnTimes {
								limitUser(c, user, &limitedUsers)
								delete(c.warnedUsers, user)
							}
						}
					}
				} else {
					delete(c.warnedUsers, user)
				}
			}

		} else {
			delete(c.warnedUsers, user)
		}
	}

	if len(limitedUsers) > 0 {
		if err := c.UpdateInboundLimiter(c.Tag, &limitedUsers); err != nil {
			log.Print(err)
		}
	}

	// If report traffic error, not clear the traffic
	if err := c.reportTraffic(readings); err != nil {
		log.Print(err)
	}
	// Report Online info
	if onlineDevice, err := c.GetOnlineDevice(c.Tag); err != nil {
		log.Print(err)
	} else if len(*onlineDevice) > 0 {
		if err = c.apiClient.ReportNodeOnlineUsers(onlineDevice); err != nil {
			log.Print(err)
		} else {
			log.Printf("%s Report %d online users", c.logPrefix(), len(*onlineDevice))
		}
	}
	// Report Illegal user
	if detectResult, err := c.GetDetectResult(c.Tag); err != nil {
		log.Print(err)
	} else if len(*detectResult) > 0 {
		if err = c.apiClient.ReportIllegal(detectResult); err != nil {
			log.Print(err)
		} else {
			log.Printf("%s Report %d illegal behaviors", c.logPrefix(), len(*detectResult))
		}

	}

	return nil
}

func (c *Controller) buildNodeTag() string {
	return c.buildNodeTagFor(c.nodeInfo)
}

func (c *Controller) buildNodeTagFor(nodeInfo *api.NodeInfo) string {
	return fmt.Sprintf("%s_%s_%d", nodeInfo.NodeType, c.config.ListenIP, nodeInfo.Port)
}

func (c *Controller) logPrefix() string {
	if c.nodeInfo == nil {
		return fmt.Sprintf("[%s] %s(ID=%d)", c.clientInfo.APIHost, c.clientInfo.NodeType, c.clientInfo.NodeID)
	}
	return fmt.Sprintf("[%s] %s(ID=%d)", c.clientInfo.APIHost, c.nodeInfo.NodeType, c.nodeInfo.NodeID)
}

// Check Cert
func (c *Controller) certMonitor() error {
	if c.nodeInfo != nil && c.nodeInfo.EnableTLS {
		certConfig := effectiveCertConfig(c.config, c.nodeInfo)
		if certConfig == nil {
			return nil
		}
		switch certConfig.CertMode {
		case "dns", "http", "tls":
			lego, err := mylego.New(certConfig)
			if err != nil {
				log.Print(err)
			}
			// Xray-core supports the OcspStapling certification hot renew
			_, _, _, err = lego.RenewCert()
			if err != nil {
				log.Print(err)
			}
		}
	}

	return nil
}

func (c *Controller) removeInbound(tag string) error {
	err := c.ibm.RemoveHandler(context.Background(), tag)
	return err
}

func (c *Controller) removeOutbound(tag string) error {
	err := c.obm.RemoveHandler(context.Background(), tag)
	return err
}

func (c *Controller) addInbound(config *core.InboundHandlerConfig) error {
	rawHandler, err := core.CreateObject(c.server, config)
	if err != nil {
		return err
	}

	handler, ok := rawHandler.(inbound.Handler)
	if !ok {
		return fmt.Errorf("not an InboundHandler: %s", err)
	}
	if err := c.ibm.AddHandler(context.Background(), handler); err != nil {
		return err
	}

	return nil
}

func (c *Controller) addOutbound(config *core.OutboundHandlerConfig) error {
	rawHandler, err := core.CreateObject(c.server, config)
	if err != nil {
		return err
	}

	handler, ok := rawHandler.(outbound.Handler)
	if !ok {
		return fmt.Errorf("not an InboundHandler: %s", err)
	}
	if err := c.obm.AddHandler(context.Background(), handler); err != nil {
		return err
	}

	return nil
}

func (c *Controller) addUsers(users []*protocol.User, tag string) error {
	handler, err := c.ibm.GetHandler(context.Background(), tag)
	if err != nil {
		return fmt.Errorf("no such inbound tag: %s", err)
	}

	inboundInstance, ok := handler.(proxy.GetInbound)
	if !ok {
		return fmt.Errorf("handler %s has not implemented proxy.GetInbound", tag)
	}

	userManager, ok := inboundInstance.GetInbound().(proxy.UserManager)
	if !ok {
		return fmt.Errorf("handler %s has not implemented proxy.UserManager", tag)
	}

	for _, item := range users {
		mUser, err := item.ToMemoryUser()
		if err != nil {
			return err
		}
		err = userManager.AddUser(context.Background(), mUser)
		if err != nil {
			return err
		}
	}

	return nil
}

func (c *Controller) removeUsers(users []string, tag string) error {
	handler, err := c.ibm.GetHandler(context.Background(), tag)
	if err != nil {
		return fmt.Errorf("no such inbound tag: %s", err)
	}

	inboundInstance, ok := handler.(proxy.GetInbound)
	if !ok {
		return fmt.Errorf("handler %s is not implement proxy.GetInbound", tag)
	}

	userManager, ok := inboundInstance.GetInbound().(proxy.UserManager)
	if !ok {
		return fmt.Errorf("handler %s is not implement proxy.UserManager", err)
	}

	for _, email := range users {
		err = userManager.RemoveUser(context.Background(), email)
		if err != nil {
			return err
		}
	}

	return nil
}

func (c *Controller) getTraffic(email string) (up int64, down int64, upCounter stats.Counter, downCounter stats.Counter) {
	if c.stm == nil {
		return 0, 0, nil, nil
	}
	upName := "user>>>" + email + ">>>traffic>>>uplink"
	downName := "user>>>" + email + ">>>traffic>>>downlink"
	upCounter = c.stm.GetCounter(upName)
	downCounter = c.stm.GetCounter(downName)

	if upCounter != nil {
		if v := upCounter.Value(); v > 0 {
			up = v
		} else {
			upCounter = nil
		}
	}

	if downCounter != nil {
		if v := downCounter.Value(); v > 0 {
			down = v
		} else {
			downCounter = nil
		}
	}

	return up, down, upCounter, downCounter
}

// trafficCounter pairs a stats counter with the amount read from it
// for one report, so reset can subtract exactly what was reported.
type trafficCounter struct {
	counter stats.Counter
	amount  int64
}

// trafficReading is one user's counters under a given node tag.
type trafficReading struct {
	user     api.UserInfo
	up, down int64
	counters []trafficCounter
}

// collectTraffic reads every listed user's counters under tag
// (which may be an old tag about to be abandoned).
func (c *Controller) collectTraffic(users []api.UserInfo, tag string) []trafficReading {
	readings := make([]trafficReading, 0, len(users))
	for i := range users {
		user := users[i]
		up, down, upCounter, downCounter := c.getTraffic(buildUserTagFor(tag, &user))
		reading := trafficReading{user: user, up: up, down: down}
		if upCounter != nil {
			reading.counters = append(reading.counters, trafficCounter{counter: upCounter, amount: up})
		}
		if downCounter != nil {
			reading.counters = append(reading.counters, trafficCounter{counter: downCounter, amount: down})
		}
		readings = append(readings, reading)
	}
	return readings
}

// reportTraffic reports the non-zero readings and, only on success,
// subtracts the reported amounts from their counters. On failure
// counters keep their values so the traffic is retried next cycle
// (or by a later flush while the user/tag is still reachable).
func (c *Controller) reportTraffic(readings []trafficReading) error {
	var userTraffic []api.UserTraffic
	var counters []trafficCounter
	for _, reading := range readings {
		if reading.up > 0 || reading.down > 0 {
			userTraffic = append(userTraffic, api.UserTraffic{
				UID:      reading.user.UID,
				Email:    reading.user.Email,
				Upload:   reading.up,
				Download: reading.down})
			counters = append(counters, reading.counters...)
		}
	}
	if len(userTraffic) == 0 {
		return nil
	}
	if c.config == nil || !c.config.DisableUploadTraffic {
		if c.apiClient == nil {
			return errors.New("report traffic: no api client")
		}
		if err := c.apiClient.ReportUserTraffic(&userTraffic); err != nil {
			return err
		}
	}
	c.resetTraffic(counters)
	return nil
}

// flushTraffic reports and clears the listed users' traffic under
// tag immediately, instead of waiting for the periodic report.
// Callers use it right before those users or that tag stop being
// reachable by the periodic loop (user deleted, node hidden,
// node tag changed); otherwise the counters would be orphaned
// and their traffic lost. Callers log a failure and continue:
// availability first, counters keep their values on failure.
func (c *Controller) flushTraffic(users []api.UserInfo, tag string) error {
	if len(users) == 0 || tag == "" {
		return nil
	}
	return c.reportTraffic(c.collectTraffic(users, tag))
}

// resetTraffic subtracts exactly the reported amounts instead of
// Set(0): traffic that arrived between reading the counters and
// the panel accepting the report stays in the counter for the
// next report instead of being wiped.
func (c *Controller) resetTraffic(counters []trafficCounter) {
	for _, tc := range counters {
		if tc.counter != nil && tc.amount != 0 {
			tc.counter.Add(-tc.amount)
		}
	}
}

func (c *Controller) AddInboundLimiter(tag string, nodeSpeedLimit uint64, userList *[]api.UserInfo) error {
	err := c.dispatcher.Limiter.AddInboundLimiter(tag, nodeSpeedLimit, userList)
	return err
}

func (c *Controller) UpdateInboundLimiter(tag string, updatedUserList *[]api.UserInfo) error {
	err := c.dispatcher.Limiter.UpdateInboundLimiter(tag, updatedUserList)
	return err
}

func (c *Controller) DeleteInboundLimiter(tag string) error {
	err := c.dispatcher.Limiter.DeleteInboundLimiter(tag)
	return err
}

func (c *Controller) GetOnlineDevice(tag string) (*[]api.OnlineUser, error) {
	return c.dispatcher.Limiter.GetOnlineDevice(tag)
}

func (c *Controller) UpdateRule(tag string, newRuleList []api.DetectRule) error {
	err := c.dispatcher.RuleManager.UpdateRule(tag, newRuleList)
	return err
}

func (c *Controller) GetDetectResult(tag string) (*[]api.DetectResult, error) {
	return c.dispatcher.RuleManager.GetDetectResult(tag)
}
