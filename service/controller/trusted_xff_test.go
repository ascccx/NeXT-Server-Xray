package controller

import "testing"

func TestExpandTrustedXForwardedFor(t *testing.T) {
	got := expandTrustedXForwardedFor([]string{"cloudflare", "X-Secret-CDN", "bad header!"})
	if len(got) != 2 || got[0] != "CF-Connecting-IP" || got[1] != "X-Secret-CDN" {
		t.Fatalf("got %v", got)
	}
}
