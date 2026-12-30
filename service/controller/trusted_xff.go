package controller

import (
	"log"
	"regexp"
	"strings"
)

var headerNamePattern = regexp.MustCompile(`^[A-Za-z0-9-]+$`)

// expandTrustedXForwardedFor resolves the panel
// trusted_x_forwarded_for list. In this core,
// sockopt.trustedXForwardedFor holds trusted header names: when
// one of them is present, X-Forwarded-For's first address becomes
// the client IP. "cloudflare" expands to CF-Connecting-IP, which
// Cloudflare always sets; other entries are header names (e.g. a
// secret header injected by your CDN). Invalid entries warn and
// are skipped; the service always starts.
func expandTrustedXForwardedFor(list []string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(v string) {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	for _, raw := range list {
		v := strings.TrimSpace(raw)
		if strings.EqualFold(v, "cloudflare") {
			add("CF-Connecting-IP")
			continue
		}
		if headerNamePattern.MatchString(v) {
			add(v)
			continue
		}
		log.Printf("trusted_x_forwarded_for entry %q is not a header name, skipped", raw)
	}
	return out
}
