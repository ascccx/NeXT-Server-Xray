package controller

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"sort"
	"strings"

	"github.com/xtls/xray-core/infra/conf"

	"github.com/The-NeXT-Project/NeXT-Server/api"
)

// effectiveSNIGuard resolves the strict SNI guard for a TLS node.
//
//   - Panel allowed_sni "off": guard OFF, explicitly.
//   - Panel allowed_sni set (string or array): guard ON, whitelist
//     = those names.
//   - allowed_sni unset: guard ON by default, whitelist = the node
//     domain (panel host), so operators do not have to repeat it.
//     isDefault reports this case: if the certificate cannot cover
//     the host, the caller logs a warning and serves without the
//     guard instead of failing the node.
//   - Host empty or not a hostname: local CertConfig.RejectUnknownSni
//     (config.yml, default off) decides, certificate CN/SAN as the
//     implicit whitelist when on.
func effectiveSNIGuard(config *Config, nodeInfo *api.NodeInfo) (guard bool, allowed []string, isDefault bool, err error) {
	allowed, err = api.NormalizeAllowedSNI(nodeInfo.AllowedSNI)
	if err != nil {
		return false, nil, false, err
	}
	if len(allowed) == 1 && allowed[0] == "off" {
		return false, nil, false, nil
	}
	if len(allowed) > 0 {
		return true, allowed, false, nil
	}
	if host, herr := api.NormalizeAllowedSNI([]string{nodeInfo.Host}); herr == nil && len(host) == 1 {
		return true, host, true, nil
	}
	if config != nil && config.CertConfig != nil {
		return config.CertConfig.RejectUnknownSni, nil, false, nil
	}
	return false, nil, false, nil
}

// buildSNIGuardedCert returns the TLSCertConfig to serve for a TLS
// node. Without a whitelist the cert/key files are used as-is.
//
// Stock Xray enforces RejectUnknownSNI by matching the client SNI
// (lower-cased; empty SNI is rejected) against the leaf CN and SAN
// DNS names, with "*.example.com" matching one label. To make an
// allowed_sni whitelist real enforcement on top of that:
//
//   - CA-issued cert whose CN/SAN already cover every allowed name:
//     files used as-is with the guard on. Note the stock limitation:
//     other SAN names on the cert are also accepted, so a whitelist
//     narrower than the SAN cannot be narrowed for CA certs.
//   - CA-issued cert missing allowed names: startup error naming
//     the uncovered names; the guard is never silently disabled.
//   - Self-signed cert (subject == issuer, signature verifies with
//     its own key): re-issued in memory with SAN set to exactly the
//     whitelist, signed with the existing key, same validity
//     window. This both covers names the original SAN lacked (the
//     usual self-signed setup) and narrows a wider SAN. The user's
//     cert/key files are not modified, but the served fingerprint
//     differs from the file, so clients pinning the original
//     fingerprint must pin the new one or skip verification.
func buildSNIGuardedCert(certFile, keyFile string, allowed []string) (*conf.TLSCertConfig, error) {
	fileCert := &conf.TLSCertConfig{CertFile: certFile, KeyFile: keyFile, OcspStapling: 3600}
	if len(allowed) == 0 {
		return fileCert, nil
	}

	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		return nil, fmt.Errorf("allowed_sni: read certificate file: %s", err)
	}
	leaf, err := parseLeafCert(certPEM)
	if err != nil {
		return nil, fmt.Errorf("allowed_sni: %s", err)
	}

	certNames := certDNSNames(leaf)
	uncovered := uncoveredNames(allowed, certNames)
	selfSigned := isSelfSigned(leaf)

	if !selfSigned {
		if len(uncovered) > 0 {
			return nil, fmt.Errorf("allowed_sni %s not covered by certificate CN/SAN %s: add those names to the certificate SAN or remove them from allowed_sni", strings.Join(uncovered, ", "), strings.Join(certNames, ", "))
		}
		return fileCert, nil
	}

	if len(uncovered) == 0 && sameNameSet(allowed, certNames) {
		return fileCert, nil
	}

	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, fmt.Errorf("allowed_sni: read key file: %s", err)
	}
	priv, err := parsePrivateKey(keyPEM)
	if err != nil {
		return nil, fmt.Errorf("allowed_sni: %s", err)
	}
	reissuedPEM, err := reissueSelfSigned(leaf, priv, allowed)
	if err != nil {
		return nil, fmt.Errorf("allowed_sni: re-issue self-signed certificate: %s", err)
	}
	// Inline cert + key; no OCSP stapling for a self-signed leaf.
	return &conf.TLSCertConfig{
		CertStr: []string{string(reissuedPEM)},
		KeyStr:  []string{string(keyPEM)},
	}, nil
}

func parseLeafCert(certPEM []byte) (*x509.Certificate, error) {
	rest := certPEM
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		leaf, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse certificate: %s", err)
		}
		return leaf, nil
	}
	return nil, fmt.Errorf("no CERTIFICATE block in certificate file")
}

func parsePrivateKey(keyPEM []byte) (crypto.Signer, error) {
	rest := keyPEM
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if !strings.Contains(block.Type, "PRIVATE KEY") {
			continue
		}
		if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
			if signer, ok := key.(crypto.Signer); ok {
				return signer, nil
			}
			return nil, fmt.Errorf("private key type %T cannot sign", key)
		}
		if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
			return key, nil
		}
		if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
			return key, nil
		}
		return nil, fmt.Errorf("unsupported private key format %q", block.Type)
	}
	return nil, fmt.Errorf("no PRIVATE KEY block in key file")
}

// certDNSNames returns the lower-cased CN + SAN DNS names stock
// Xray matches SNI against.
func certDNSNames(leaf *x509.Certificate) []string {
	seen := map[string]struct{}{}
	names := []string{}
	add := func(name string) {
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "" {
			return
		}
		if _, dup := seen[name]; dup {
			return
		}
		seen[name] = struct{}{}
		names = append(names, name)
	}
	add(leaf.Subject.CommonName)
	for _, name := range leaf.DNSNames {
		add(name)
	}
	sort.Strings(names)
	return names
}

// uncoveredNames returns allowed entries no cert name covers. An
// exact allowed name is covered by itself or a one-label wildcard;
// a wildcard allowed entry is only covered by the identical
// wildcard on the cert.
func uncoveredNames(allowed, certNames []string) []string {
	certSet := make(map[string]struct{}, len(certNames))
	for _, name := range certNames {
		certSet[name] = struct{}{}
	}
	var uncovered []string
	for _, name := range allowed {
		if _, ok := certSet[name]; ok {
			continue
		}
		if !strings.HasPrefix(name, "*.") {
			if i := strings.IndexByte(name, '.'); i >= 0 {
				if _, ok := certSet["*"+name[i:]]; ok {
					continue
				}
			}
		}
		uncovered = append(uncovered, name)
	}
	return uncovered
}

func sameNameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	set := make(map[string]struct{}, len(a))
	for _, name := range a {
		set[name] = struct{}{}
	}
	for _, name := range b {
		if _, ok := set[name]; !ok {
			return false
		}
	}
	return true
}

func isSelfSigned(leaf *x509.Certificate) bool {
	if !bytes.Equal(leaf.RawSubject, leaf.RawIssuer) {
		return false
	}
	return leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) == nil
}

func reissueSelfSigned(leaf *x509.Certificate, priv crypto.Signer, allowed []string) ([]byte, error) {
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, err
	}
	subject := leaf.Subject
	// Stock Xray compares CN against the lower-cased SNI, so keep CN
	// lower-case and inside the whitelist.
	subject.CommonName = allowed[0]
	keyUsage := leaf.KeyUsage
	if keyUsage == 0 {
		keyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
	}
	extKeyUsage := leaf.ExtKeyUsage
	if len(extKeyUsage) == 0 {
		extKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               subject,
		NotBefore:             leaf.NotBefore,
		NotAfter:              leaf.NotAfter,
		KeyUsage:              keyUsage,
		ExtKeyUsage:           extKeyUsage,
		BasicConstraintsValid: true,
		IsCA:                  leaf.IsCA,
		MaxPathLen:            leaf.MaxPathLen,
		MaxPathLenZero:        leaf.MaxPathLenZero,
		DNSNames:              allowed,
		SubjectKeyId:          leaf.SubjectKeyId,
		AuthorityKeyId:        leaf.AuthorityKeyId,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, priv.Public(), priv)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}
