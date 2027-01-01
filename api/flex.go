package api

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// FlexBool is a bool that also accepts the forms panels commonly
// emit: true/false, 1/0 and "1"/"0" (also "true"/"false").
// Set reports whether the panel sent the field at all, so callers
// can tell "not issued" apart from an explicit false.
type FlexBool struct {
	Set   bool
	Value bool
}

func (b *FlexBool) UnmarshalJSON(data []byte) error {
	s := strings.TrimSpace(string(data))
	if s == "" || s == "null" {
		*b = FlexBool{}
		return nil
	}
	if len(s) >= 2 && s[0] == '"' {
		var str string
		if err := json.Unmarshal(data, &str); err != nil {
			return err
		}
		s = strings.TrimSpace(str)
	}
	switch strings.ToLower(s) {
	case "true", "1":
		*b = FlexBool{Set: true, Value: true}
	case "false", "0":
		*b = FlexBool{Set: true, Value: false}
	default:
		if n, err := strconv.ParseFloat(s, 64); err == nil {
			*b = FlexBool{Set: true, Value: n != 0}
			return nil
		}
		return fmt.Errorf("invalid boolean value %q", s)
	}
	return nil
}

// NormalizeDNSType validates a panel dns_type value and returns
// its canonical form (AsIs, UseIP, UseIPv4 or UseIPv6), matched
// case-insensitively. Empty input returns empty; anything else
// returns ok=false so the caller can warn and ignore it instead
// of failing the node.
func NormalizeDNSType(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return "", true
	case "asis":
		return "AsIs", true
	case "useip":
		return "UseIP", true
	case "useipv4":
		return "UseIPv4", true
	case "useipv6":
		return "UseIPv6", true
	default:
		return "", false
	}
}
