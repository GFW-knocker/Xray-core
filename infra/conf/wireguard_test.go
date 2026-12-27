package conf_test

import (
	"encoding/json"
	"testing"

	. "github.com/GFW-knocker/Xray-core/infra/conf"
	"github.com/GFW-knocker/Xray-core/proxy/wireguard"
)

func TestWireGuardWrotation(t *testing.T) {
	const (
		key  = `"0000000000000000000000000000000000000000000000000000000000000001"`
		peer = `{"publicKey": ` + key + `, "endpoint": "192.0.2.1:1"}`
	)
	for _, c := range []struct {
		name   string
		client bool
		peers  string
		extra  string
		want   int32
		fails  bool
	}{
		{"unset", true, peer, ``, 0, false},
		{"zero", true, peer, `, "wrotation": 0`, 0, false},
		{"set", true, peer, `, "wrotation": 9`, 9, false},
		{"negative", true, peer, `, "wrotation": -1`, 0, true},
		{"two peers", true, peer + "," + peer, `, "wrotation": 9`, 0, true},
		{"two peers, unset", true, peer + "," + peer, ``, 0, false},
		{"inbound", false, peer, `, "wrotation": 9`, 0, true},
		{"inbound, unset", false, peer, ``, 0, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			config := &WireGuardConfig{IsClient: c.client}
			if err := json.Unmarshal([]byte(`{"secretKey": `+key+`, "peers": [`+c.peers+`]`+c.extra+`}`), config); err != nil {
				t.Fatal(err)
			}
			built, err := config.Build()
			if (err != nil) != c.fails {
				t.Fatal("unexpected result: ", err)
			}
			if err == nil && built.(*wireguard.DeviceConfig).Wrotation != c.want {
				t.Error("wrotation: ", built.(*wireguard.DeviceConfig).Wrotation)
			}
		})
	}
}
