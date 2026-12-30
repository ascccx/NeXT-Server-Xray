package controller

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/The-NeXT-Project/NeXT-Server/api"
	"github.com/The-NeXT-Project/NeXT-Server/common/mylego"
)

func TestEffectiveSNIGuardPrecedence(t *testing.T) {
	localOn := &Config{CertConfig: &mylego.CertConfig{RejectUnknownSni: true}}
	localOff := &Config{CertConfig: &mylego.CertConfig{RejectUnknownSni: false}}
	cases := []struct {
		name  string
		cfg   *Config
		node  *api.NodeInfo
		guard bool
	}{
		{"no allowed_sni, local off", localOff, &api.NodeInfo{}, false},
		{"no allowed_sni, local on (cert CN/SAN whitelist)", localOn, &api.NodeInfo{}, true},
		{"allowed_sni turns guard on despite local off", localOff, &api.NodeInfo{AllowedSNI: []string{"Node.Example.com"}}, true},
		{"allowed_sni wins over local on", localOn, &api.NodeInfo{AllowedSNI: []string{"node.example.com"}}, true},
		{"unset allowed_sni defaults to host whitelist", localOff, &api.NodeInfo{Host: "node.example.com"}, true},
		{"allowed_sni off disables default guard", localOff, &api.NodeInfo{Host: "node.example.com", AllowedSNI: []string{"off"}}, false},
		{"IP host falls back to local off", localOff, &api.NodeInfo{Host: "1.2.3.4"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			guard, allowed, _, err := effectiveSNIGuard(tc.cfg, tc.node)
			if err != nil {
				t.Fatal(err)
			}
			if guard != tc.guard {
				t.Fatalf("guard = %v, want %v", guard, tc.guard)
			}
			if len(tc.node.AllowedSNI) > 0 && tc.node.AllowedSNI[0] != "off" && (len(allowed) != 1 || allowed[0] != "node.example.com") {
				t.Fatalf("allowed not normalized: %v", allowed)
			}
		})
	}
	if _, _, _, err := effectiveSNIGuard(localOff, &api.NodeInfo{AllowedSNI: []string{"https://node.example.com:443"}}); err == nil {
		t.Fatal("expected error for invalid allowed_sni")
	}
}

func writeCertFiles(t *testing.T, certDER []byte, key *ecdsa.PrivateKey) (certFile, keyFile string) {
	t.Helper()
	dir := t.TempDir()
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile = filepath.Join(dir, "cert.pem")
	keyFile = filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

func makeKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func certTemplate(cn string, dns []string, isCA bool) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		DNSNames:              dns,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
}

func selfSignedFiles(t *testing.T, cn string, dns []string) (string, string) {
	t.Helper()
	key := makeKey(t)
	tmpl := certTemplate(cn, dns, false)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return writeCertFiles(t, der, key)
}

func caSignedFiles(t *testing.T, cn string, dns []string) (string, string) {
	t.Helper()
	caKey := makeKey(t)
	caTmpl := certTemplate("Test CA", nil, true)
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey := makeKey(t)
	leafTmpl := certTemplate(cn, dns, false)
	der, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return writeCertFiles(t, der, leafKey)
}

func TestBuildSNIGuardedCertSelfSignedReissue(t *testing.T) {
	// Self-signed cert whose SAN does not cover the whitelist: the
	// served cert is re-issued in memory with SAN == whitelist.
	certFile, keyFile := selfSignedFiles(t, "localhost", []string{"localhost"})
	cfg, err := buildSNIGuardedCert(certFile, keyFile, []string{"node.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.CertFile != "" || len(cfg.CertStr) != 1 || len(cfg.KeyStr) != 1 {
		t.Fatalf("expected inline re-issued cert, got %+v", cfg)
	}
	leaf, err := parseLeafCert([]byte(cfg.CertStr[0]))
	if err != nil {
		t.Fatal(err)
	}
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != "node.example.com" || leaf.Subject.CommonName != "node.example.com" {
		t.Fatalf("re-issued SAN/CN wrong: %v %q", leaf.DNSNames, leaf.Subject.CommonName)
	}
	if !isSelfSigned(leaf) {
		t.Fatal("re-issued cert must stay self-signed")
	}
}

func TestBuildSNIGuardedCertSelfSignedNarrows(t *testing.T) {
	certFile, keyFile := selfSignedFiles(t, "a.example.com", []string{"a.example.com", "b.example.com"})
	cfg, err := buildSNIGuardedCert(certFile, keyFile, []string{"a.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.CertStr) != 1 {
		t.Fatalf("expected narrowing re-issue, got %+v", cfg)
	}
	leaf, err := parseLeafCert([]byte(cfg.CertStr[0]))
	if err != nil {
		t.Fatal(err)
	}
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != "a.example.com" {
		t.Fatalf("narrowed SAN wrong: %v", leaf.DNSNames)
	}
}

func TestBuildSNIGuardedCertSelfSignedExactMatchUsesFile(t *testing.T) {
	certFile, keyFile := selfSignedFiles(t, "node.example.com", []string{"node.example.com"})
	cfg, err := buildSNIGuardedCert(certFile, keyFile, []string{"node.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.CertFile != certFile || len(cfg.CertStr) != 0 {
		t.Fatalf("exact match should keep file cert, got %+v", cfg)
	}
}

func TestBuildSNIGuardedCertCA(t *testing.T) {
	// Covered (even if whitelist narrower than SAN): file cert used.
	certFile, keyFile := caSignedFiles(t, "a.example.com", []string{"a.example.com", "b.example.com"})
	cfg, err := buildSNIGuardedCert(certFile, keyFile, []string{"a.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.CertFile != certFile {
		t.Fatalf("CA covered cert should be used as-is, got %+v", cfg)
	}

	// Uncovered: clear error, guard never silently disabled.
	certFile, keyFile = caSignedFiles(t, "other.example.com", []string{"other.example.com"})
	_, err = buildSNIGuardedCert(certFile, keyFile, []string{"node.example.com"})
	if err == nil || !strings.Contains(err.Error(), "node.example.com") {
		t.Fatalf("expected uncovered-name error, got %v", err)
	}
}

func TestBuildStreamSettingSNIGuard(t *testing.T) {
	certFile, keyFile := selfSignedFiles(t, "localhost", []string{"localhost"})
	cfg := &Config{
		ListenIP: "127.0.0.1",
		CertConfig: &mylego.CertConfig{
			CertMode: "file", CertFile: certFile, KeyFile: keyFile,
		},
	}
	node := &api.NodeInfo{
		NodeType: "trojan", Port: 10001, TransportProtocol: "tcp",
		Host: "node.example.com", EnableTLS: true, Security: "tls",
		AllowedSNI: []string{"node.example.com"},
	}
	stream, err := buildStreamSetting(cfg, node, "trojan")
	if err != nil {
		t.Fatal(err)
	}
	if stream.TLSSettings == nil || !stream.TLSSettings.RejectUnknownSNI {
		t.Fatalf("allowed_sni must turn guard on: %+v", stream.TLSSettings)
	}
	if len(stream.TLSSettings.Certs) != 1 || len(stream.TLSSettings.Certs[0].CertStr) != 1 {
		t.Fatalf("expected inline re-issued cert: %+v", stream.TLSSettings.Certs)
	}
	// Full inbound build must also succeed with the inline cert.
	if _, err := InboundBuilder(cfg, node, "trojan_sni"); err != nil {
		t.Fatalf("InboundBuilder: %v", err)
	}

	// Whatever allowed_sni holds, the service must start: on a
	// non-TLS node it is ignored, and a malformed whitelist only
	// disables the guard for that node.
	plain := &api.NodeInfo{NodeType: "vmess", Port: 10002, TransportProtocol: "tcp", Security: "none", AllowedSNI: []string{"node.example.com"}}
	if _, err := buildStreamSetting(cfg, plain, "vmess"); err != nil {
		t.Fatalf("allowed_sni on non-TLS node must not fail build: %v", err)
	}
	bad := &api.NodeInfo{NodeType: "trojan", Port: 10003, TransportProtocol: "tcp", Host: "node.example.com", EnableTLS: true, Security: "tls", AllowedSNI: []string{"bad_name!.example.com"}}
	stream, err = buildStreamSetting(cfg, bad, "trojan")
	if err != nil {
		t.Fatalf("malformed allowed_sni must not fail build: %v", err)
	}
	if stream.TLSSettings.RejectUnknownSNI {
		t.Fatal("malformed allowed_sni must disable the guard")
	}
}
