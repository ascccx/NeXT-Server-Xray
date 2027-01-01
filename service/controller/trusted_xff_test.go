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

// CF-Connecting-IP preference is the NeXT-Server patch in
// third_party/xray-core/common/protocol/http/headers.go.
func TestApplyTrustedXForwardedForPrefersCFConnectingIP(t *testing.T) {
	remote := &xnet.TCPAddr{IP: xnet.ParseAddress("203.0.113.1").IP(), Port: 12345}
	trusted := []string{"CF-Connecting-IP"}
	cases := []struct {
		name    string
		headers map[string]string
		trusted []string
		want    string
	}{
		{"cf v4 wins over relay xff", map[string]string{"CF-Connecting-IP": "198.51.100.7", "X-Forwarded-For": "192.0.2.9, 198.51.100.7"}, trusted, "198.51.100.7"},
		{"cf v6 wins over relay xff", map[string]string{"CF-Connecting-IP": "2001:db8::7", "X-Forwarded-For": "2001:db8:1::9"}, trusted, "2001:db8::7"},
		{"cf without xff", map[string]string{"CF-Connecting-IP": "198.51.100.7"}, trusted, "198.51.100.7"},
		{"invalid cf falls back to xff", map[string]string{"CF-Connecting-IP": "not-an-ip", "X-Forwarded-For": "198.51.100.7"}, trusted, "198.51.100.7"},
		{"no cf header keeps remote (upstream semantics)", map[string]string{"X-Forwarded-For": "198.51.100.7, 192.0.2.9"}, trusted, "203.0.113.1"},
		{"cf not trusted is ignored", map[string]string{"CF-Connecting-IP": "198.51.100.7", "X-Forwarded-For": "192.0.2.9", "X-Secret-CDN": "1"}, []string{"X-Secret-CDN"}, "192.0.2.9"},
		{"nothing configured keeps remote", map[string]string{"CF-Connecting-IP": "198.51.100.7"}, nil, "203.0.113.1"},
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
