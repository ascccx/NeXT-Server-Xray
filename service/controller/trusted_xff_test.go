package controller

import (
	"net/http"
	"testing"

	xnet "github.com/xtls/xray-core/common/net"
	http_proto "github.com/xtls/xray-core/common/protocol/http"
)

func TestExpandTrustedXForwardedFor(t *testing.T) {
	got := expandTrustedXForwardedFor([]string{"cloudflare", "X-Secret-CDN", "bad header!"})
	if len(got) != 2 || got[0] != "CF-Connecting-IP" || got[1] != "X-Secret-CDN" {
		t.Fatalf("got %v", got)
	}
}

// CF-Connecting-IP is only the trusted marker; its value is not used.
// Measured chain behind a CDN relay: X-Forwarded-For is
// "real client IP, relay IP" while CF-Connecting-IP carries the relay
// IP (the relay is what connects to Cloudflare), so the first XFF
// entry is the real client IP.
func TestApplyTrustedXForwardedForUsesFirstXFFEntry(t *testing.T) {
	remote := &xnet.TCPAddr{IP: xnet.ParseAddress("203.0.113.1").IP(), Port: 12345}
	trusted := []string{"CF-Connecting-IP"}
	cases := []struct {
		name    string
		headers map[string]string
		trusted []string
		want    string
	}{
		{"xff first wins over cf relay value v4", map[string]string{"CF-Connecting-IP": "192.0.2.9", "X-Forwarded-For": "198.51.100.7, 192.0.2.9"}, trusted, "198.51.100.7"},
		{"xff first wins over cf relay value v6", map[string]string{"CF-Connecting-IP": "2001:db8:1::9", "X-Forwarded-For": "2001:db8::7, 2001:db8:1::9"}, trusted, "2001:db8::7"},
		{"cf marker without xff keeps remote", map[string]string{"CF-Connecting-IP": "198.51.100.7"}, trusted, "203.0.113.1"},
		{"invalid xff first keeps remote", map[string]string{"CF-Connecting-IP": "198.51.100.7", "X-Forwarded-For": "not-an-ip"}, trusted, "203.0.113.1"},
		{"no trusted header present keeps remote", map[string]string{"X-Forwarded-For": "198.51.100.7, 192.0.2.9"}, trusted, "203.0.113.1"},
		{"secret header marker uses xff first", map[string]string{"CF-Connecting-IP": "192.0.2.9", "X-Forwarded-For": "198.51.100.7, 192.0.2.9", "X-Secret-CDN": "1"}, []string{"X-Secret-CDN"}, "198.51.100.7"},
		{"nothing configured keeps remote", map[string]string{"CF-Connecting-IP": "198.51.100.7", "X-Forwarded-For": "198.51.100.7"}, nil, "203.0.113.1"},
	}
	for _, c := range cases {
		h := http.Header{}
		for k, v := range c.headers {
			h.Set(k, v)
		}
		got := http_proto.ApplyTrustedXForwardedFor(h, c.trusted, remote)
		ip := got.(*xnet.TCPAddr).IP.String()
		if ip != c.want {
			t.Errorf("%s: got %s want %s", c.name, ip, c.want)
		}
	}
}
