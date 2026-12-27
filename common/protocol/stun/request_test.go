package stun

import (
	"strings"
	"testing"

	"github.com/pion/stun/v3"
)

func TestBindingRequest(t *testing.T) {
	seen := map[string]bool{}
	for range 200 {
		raw := BindingRequest()
		if len(raw) != RequestSize {
			t.Fatal("length ", len(raw))
		}
		m := stun.New()
		if err := stun.Decode(raw, m); err != nil {
			t.Fatal(err)
		}
		if m.Type != stun.BindingRequest {
			t.Fatal("type ", m.Type)
		}
		if err := stun.Fingerprint.Check(m); err != nil {
			t.Fatal(err)
		}
		var name stun.Username
		if err := name.GetFrom(m); err != nil {
			t.Fatal(err)
		}
		if parts := strings.Split(name.String(), ":"); len(parts) != 2 || len(parts[0]) != 4 || len(parts[1]) != 4 {
			t.Fatal("username ", name)
		}
		var types []stun.AttrType
		for _, a := range m.Attributes {
			types = append(types, a.Type)
		}
		if n := len(types); n != 6 || types[n-2] != stun.AttrMessageIntegrity || types[n-1] != stun.AttrFingerprint {
			t.Fatal("attributes ", types)
		}
		for _, part := range []string{string(m.TransactionID[:]), name.String()} {
			if seen[part] {
				t.Fatal("repeated: ", part)
			}
			seen[part] = true
		}
	}
}
