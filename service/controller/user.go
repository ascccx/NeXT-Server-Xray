package controller

import (
	"fmt"
	"strings"

	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy/anytls"
	hyaccount "github.com/xtls/xray-core/proxy/hysteria/account"
	"github.com/xtls/xray-core/proxy/shadowsocks"
	"github.com/xtls/xray-core/proxy/shadowsocks_2022"
	"github.com/xtls/xray-core/proxy/trojan"
	"github.com/xtls/xray-core/proxy/tuic"
	"github.com/xtls/xray-core/proxy/vless"

	"github.com/The-NeXT-Project/NeXT-Server/api"
)

// userSecret is the credential panel users authenticate with on
// protocols that take a single password/auth string. It matches the
// historical trojan mapping (UUID) and falls back to the panel
// password when a user has no UUID.
func userSecret(user *api.UserInfo) string {
	if user.UUID != "" {
		return user.UUID
	}
	return user.Passwd
}

func (c *Controller) buildVmessUser(userInfo *[]api.UserInfo) (users []*protocol.User) {
	users = make([]*protocol.User, len(*userInfo))
	for i, user := range *userInfo {
		vmessAccount := &conf.VMessAccount{
			ID:       user.UUID,
			Security: "auto",
		}
		users[i] = &protocol.User{
			Level:   0,
			Email:   c.buildUserTag(&user),
			Account: serial.ToTypedMessage(vmessAccount.Build()),
		}
	}
	return users
}

func (c *Controller) buildVlessUser(userInfo *[]api.UserInfo, flow string) (users []*protocol.User) {
	users = make([]*protocol.User, len(*userInfo))
	for i, user := range *userInfo {
		users[i] = &protocol.User{
			Level: 0,
			Email: c.buildUserTag(&user),
			Account: serial.ToTypedMessage(&vless.Account{
				Id:   user.UUID,
				Flow: flow,
			}),
		}
	}
	return users
}

func (c *Controller) buildTrojanUser(userInfo *[]api.UserInfo) (users []*protocol.User) {
	users = make([]*protocol.User, len(*userInfo))
	for i, user := range *userInfo {
		users[i] = &protocol.User{
			Level: 0,
			Email: c.buildUserTag(&user),
			Account: serial.ToTypedMessage(&trojan.Account{
				Password: userSecret(&user),
			}),
		}
	}
	return users
}

func (c *Controller) buildSSUser(userInfo *[]api.UserInfo) (users []*protocol.User) {
	users = make([]*protocol.User, len(*userInfo))
	for i, user := range *userInfo {
		// Node-configured method wins so subscription and server agree;
		// fall back to the per-user method when the node sets none.
		method := user.Method
		if c.nodeInfo != nil && c.nodeInfo.CipherMethod != "" {
			method = c.nodeInfo.CipherMethod
		}
		users[i] = &protocol.User{
			Level: 0,
			Email: c.buildUserTag(&user),
			Account: serial.ToTypedMessage(&shadowsocks.Account{
				Password:   user.Passwd,
				CipherType: cipherFromString(method),
				// IV check moved from the inbound settings to the
				// per-account flag in the upgraded core.
				IvCheck: c.config == nil || !c.config.DisableIVCheck,
			}),
		}
	}
	return users
}

func (c *Controller) buildSS2022User(userInfo *[]api.UserInfo) (users []*protocol.User) {
	users = make([]*protocol.User, len(*userInfo))
	for i, user := range *userInfo {
		users[i] = &protocol.User{
			Level: 0,
			Email: c.buildUserTag(&user),
			// shadowsocks_2022.User was replaced by Account{Key}
			// in the upgraded core.
			Account: serial.ToTypedMessage(&shadowsocks_2022.Account{
				Key: user.Passwd,
			}),
		}
	}
	return users
}

func (c *Controller) buildHysteria2User(userInfo *[]api.UserInfo) (users []*protocol.User) {
	users = make([]*protocol.User, len(*userInfo))
	for i, user := range *userInfo {
		users[i] = &protocol.User{
			Level: 0,
			Email: c.buildUserTag(&user),
			Account: serial.ToTypedMessage(&hyaccount.Account{
				Auth: userSecret(&user),
			}),
		}
	}
	return users
}

func (c *Controller) buildTuicUser(userInfo *[]api.UserInfo) (users []*protocol.User) {
	users = make([]*protocol.User, len(*userInfo))
	for i, user := range *userInfo {
		users[i] = &protocol.User{
			Level: 0,
			Email: c.buildUserTag(&user),
			Account: serial.ToTypedMessage(&tuic.Account{
				Uuid:     user.UUID,
				Password: userSecret(&user),
			}),
		}
	}
	return users
}

func (c *Controller) buildAnyTLSUser(userInfo *[]api.UserInfo) (users []*protocol.User) {
	users = make([]*protocol.User, len(*userInfo))
	for i, user := range *userInfo {
		users[i] = &protocol.User{
			Level: 0,
			Email: c.buildUserTag(&user),
			Account: serial.ToTypedMessage(&anytls.Account{
				Password: userSecret(&user),
			}),
		}
	}
	return users
}

func cipherFromString(c string) shadowsocks.CipherType {
	switch strings.ToLower(c) {
	case "aes-128-gcm", "aead_aes_128_gcm":
		return shadowsocks.CipherType_AES_128_GCM
	case "aes-256-gcm", "aead_aes_256_gcm":
		return shadowsocks.CipherType_AES_256_GCM
	case "chacha20-poly1305", "aead_chacha20_poly1305", "chacha20-ietf-poly1305":
		return shadowsocks.CipherType_CHACHA20_POLY1305
	case "xchacha20-poly1305", "aead_xchacha20_poly1305", "xchacha20-ietf-poly1305":
		return shadowsocks.CipherType_XCHACHA20_POLY1305
	default:
		// "none"/"plain" ciphers were removed from the core.
		return shadowsocks.CipherType_UNKNOWN
	}
}

func (c *Controller) buildUserTag(user *api.UserInfo) string {
	return buildUserTagFor(c.Tag, user)
}

// buildUserTagFor builds the stats-counter identity for a user under
// an explicit node tag. Traffic flushing needs this for the old tag
// after the node tag has already changed (or is about to).
func buildUserTagFor(tag string, user *api.UserInfo) string {
	return fmt.Sprintf("%s|%s|%d", tag, user.Email, user.UID)
}
