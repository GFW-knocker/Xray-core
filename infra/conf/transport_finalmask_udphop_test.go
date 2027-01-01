package conf

import (
	"encoding/json"
	"testing"

	"github.com/GFW-knocker/Xray-core/transport/internet/finalmask/udphop"
)

func buildUDPHop(t *testing.T, raw string) (*udphop.Config, error) {
	t.Helper()
	hop := new(UDPHop)
	if err := json.Unmarshal([]byte(raw), hop); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	built, err := hop.Build()
	if err != nil {
		return nil, err
	}
	return built.(*udphop.Config), nil
}

func TestUDPHopPacketLocal(t *testing.T) {
	for _, tc := range []struct {
		raw      string
		min, max int64
	}{
		{`{"mode": "packetLocal"}`, 6, 10},
		{`{"mode": "packetLocal", "packets": 8}`, 8, 8},
		{`{"mode": "packetLocal", "packets": "4-12"}`, 4, 12},
		{`{"mode": "packetLocal,intervalRemote", "remotePorts": "2000-2010"}`, 6, 10},
	} {
		c, err := buildUDPHop(t, tc.raw)
		if err != nil {
			t.Fatalf("%s: %v", tc.raw, err)
		}
		if !c.PacketLocal || c.Local || c.PacketsMin != tc.min || c.PacketsMax != tc.max {
			t.Errorf("%s: got packetLocal=%v local=%v packets=%d-%d, want true false %d-%d",
				tc.raw, c.PacketLocal, c.Local, c.PacketsMin, c.PacketsMax, tc.min, tc.max)
		}
		// the interval keeps its default, so NewUDPHopConn's check still passes
		if c.IntervalMin < 5 || c.IntervalMax < 5 {
			t.Errorf("%s: interval %d-%d", tc.raw, c.IntervalMin, c.IntervalMax)
		}
		if c.PacketsReceivedMin != 0 || c.PacketsReceivedMax != 0 {
			t.Errorf("%s: a received limit nobody asked for: %d-%d", tc.raw, c.PacketsReceivedMin, c.PacketsReceivedMax)
		}
	}
}

func TestUDPHopPacketsReceived(t *testing.T) {
	for raw, want := range map[string][2]int64{
		`{"mode": "packetLocal", "packets": "4-6", "packetsReceived": "3-4"}`: {3, 4},
		`{"mode": "packetLocal", "packetsReceived": 5}`:                       {5, 5},
	} {
		c, err := buildUDPHop(t, raw)
		if err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		if got := [2]int64{c.PacketsReceivedMin, c.PacketsReceivedMax}; got != want {
			t.Errorf("%s: got %v, want %v", raw, got, want)
		}
	}
}

func TestUDPHopResendAfter(t *testing.T) {
	for raw, want := range map[string][2]int64{
		`{"mode": "packetLocal"}`:                           {0, 0},
		`{"mode": "packetLocal", "resendAfter": 400}`:       {400, 400},
		`{"mode": "packetLocal", "resendAfter": "300-400"}`: {300, 400},
	} {
		c, err := buildUDPHop(t, raw)
		if err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		if got := [2]int64{c.ResendAfterMin, c.ResendAfterMax}; got != want {
			t.Errorf("%s: got %v, want %v", raw, got, want)
		}
	}
}

func TestUDPHopPacketLocalRejected(t *testing.T) {
	for _, raw := range []string{
		`{"mode": "packetLocal,intervalLocal"}`,
		`{"mode": "packetLocal", "packets": "0-5"}`,
		`{"mode": "intervalLocal", "packets": 8}`,
		`{"mode": "packetLocal", "packetsReceived": "0-4"}`,
		`{"mode": "intervalLocal", "packetsReceived": 4}`,
		`{"mode": "packetLocal", "resendAfter": 50}`,
		`{"mode": "intervalLocal", "resendAfter": 400}`,
	} {
		if _, err := buildUDPHop(t, raw); err == nil {
			t.Errorf("%s: built, want an error", raw)
		}
	}
}

// The existing modes must build exactly as before.
func TestUDPHopIntervalUnchanged(t *testing.T) {
	c, err := buildUDPHop(t, `{"mode": "intervalLocal"}`)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Local || c.PacketLocal || c.PacketsMin != 0 || c.PacketsMax != 0 || c.IntervalMin != 30 || c.IntervalMax != 30 {
		t.Errorf("got %+v", c)
	}
}
