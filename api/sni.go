package api

import (
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strings"
)

// NormalizeAllowedSNI validates and normalizes a panel allowed_sni
// list: lower-cased, trimmed, trailing dot stripped, de-duplicated
// and sorted. Entries must be hostnames or single-label wildcards
// ("*.example.com"); IPs, ports, schemes and bare "*" are rejected
// because they can never be a valid TLS SNI server name.
func NormalizeAllowedSNI(list []string) ([]string, error) {
	seen := make(map[string]struct{}, len(list))
	out := make([]string, 0, len(list))
	for _, raw := range list {
		name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
		if name == "" {
			return nil, fmt.Errorf("allowed_sni contains an empty entry")
		}
		if err := validateSNIName(name); err != nil {
			return nil, fmt.Errorf("allowed_sni entry %q is invalid: %s", raw, err)
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	sort.Strings(out)
	return out, nil
}

func validateSNIName(name string) error {
	host := name
	if strings.HasPrefix(host, "*.") {
		host = host[2:]
	} else if strings.Contains(host, "*") {
		return fmt.Errorf("wildcard is only allowed as a leading \"*.\"")
	}
	if host == "" || len(host) > 253 {
		return fmt.Errorf("hostname is empty or too long")
	}
	if net.ParseIP(host) != nil {
		return fmt.Errorf("IP addresses are not valid SNI names")
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 {
			return fmt.Errorf("empty or over-long DNS label")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("DNS label must not start or end with '-'")
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return fmt.Errorf("only letters, digits and '-' are allowed")
			}
		}
	}
	return nil
}

// StringList is a []string that also accepts a single JSON string
// (panels commonly emit "allowed_sni": "host" instead of an array).
// A string may hold several names separated by commas or semicolons.
type StringList []string

func (l *StringList) UnmarshalJSON(data []byte) error {
	if len(data) == 0 || string(data) == "null" {
		*l = nil
		return nil
	}
	if data[0] == '"' {
		var single string
		if err := json.Unmarshal(data, &single); err != nil {
			return err
		}
		parts := strings.FieldsFunc(single, func(r rune) bool {
			return r == ',' || r == ';'
		})
		out := make([]string, 0, len(parts))
		for _, part := range parts {
			if part = strings.TrimSpace(part); part != "" {
				out = append(out, part)
			}
		}
		*l = out
		return nil
	}
	var list []string
	if err := json.Unmarshal(data, &list); err != nil {
		return err
	}
	*l = list
	return nil
}
