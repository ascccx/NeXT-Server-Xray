package panel

import (
	"os"
	"path/filepath"
	"testing"
)

// Regression: loadCore must create a core instance with the fork kernel.
// The dispatcher treats FakeDNS as optional (as upstream does); requiring
// it left a pending resolution and core.New failed with
// "not all dependencies are resolved".
func TestLoadCoreCreatesInstance(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cfg := &Config{
		DnsConfigPath:      write("dns.json", `{"servers":["1.1.1.1","localhost"],"tag":"dns_inbound"}`),
		RouteConfigPath:    write("route.json", `{"domainStrategy":"IPOnDemand","rules":[{"type":"field","outboundTag":"block","ip":["10.0.0.0/8"]}]}`),
		InboundConfigPath:  write("custom_inbound.json", `[]`),
		OutboundConfigPath: write("custom_outbound.json", `[{"tag":"IPv4_out","protocol":"freedom"},{"tag":"block","protocol":"blackhole"},{"tag":"relay-out","protocol":"socks","settings":{"address":"127.0.0.1","port":1080,"user":"u","pass":"p"}}]`),
	}
	server := New(cfg).loadCore(cfg)
	if server == nil {
		t.Fatal("loadCore returned nil")
	}
}
