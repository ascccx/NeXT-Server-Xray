package api

import (
	"encoding/json"
	"testing"
)

func TestFlexBoolForms(t *testing.T) {
	cases := map[string]FlexBool{
		`true`:    {Set: true, Value: true},
		`false`:   {Set: true, Value: false},
		`1`:       {Set: true, Value: true},
		`0`:       {Set: true, Value: false},
		`"1"`:     {Set: true, Value: true},
		`"0"`:     {Set: true, Value: false},
		`"true"`:  {Set: true, Value: true},
		`"false"`: {Set: true, Value: false},
		`null`:    {},
	}
	for raw, want := range cases {
		var got FlexBool
		if err := json.Unmarshal([]byte(raw), &got); err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		if got != want {
			t.Fatalf("%s: got %+v want %+v", raw, got, want)
		}
	}
	var bad FlexBool
	if err := json.Unmarshal([]byte(`"yes"`), &bad); err == nil {
		t.Fatal("invalid boolean must error")
	}
}

func TestNormalizeDNSType(t *testing.T) {
	cases := map[string]struct {
		want string
		ok   bool
	}{
		"":         {"", true},
		"AsIs":     {"AsIs", true},
		"asis":     {"AsIs", true},
		"UseIP":    {"UseIP", true},
		"useip":    {"UseIP", true},
		" UseIPv4": {"UseIPv4", true},
		"USEIPV6":  {"UseIPv6", true},
		"bogus":    {"", false},
	}
	for raw, c := range cases {
		got, ok := NormalizeDNSType(raw)
		if got != c.want || ok != c.ok {
			t.Fatalf("%q: got %q,%v want %q,%v", raw, got, ok, c.want, c.ok)
		}
	}
}
