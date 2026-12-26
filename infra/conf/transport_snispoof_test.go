package conf_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/GFW-knocker/Xray-core/common"
	. "github.com/GFW-knocker/Xray-core/infra/conf"
	"github.com/GFW-knocker/Xray-core/transport/internet/tls"
	"google.golang.org/protobuf/proto"
)

func buildSpoof(t *testing.T, stream string) (*tls.SniSpoof, error) {
	t.Helper()
	c := new(StreamConfig)
	if err := json.Unmarshal([]byte(stream), c); err != nil {
		return nil, err
	}
	built, err := c.Build()
	if err != nil {
		return nil, err
	}
	settings, err := built.SecuritySettings[0].GetInstance()
	common.Must(err)
	return settings.(*tls.Config).SniSpoof, nil
}

func TestSniSpoof(t *testing.T) {
	for spoof, want := range map[string]*tls.SniSpoof{
		`{"sni": "White.example.com"}`:        {Method: "ghost", Sni: []string{"white.example.com"}, DelayMin: 20, DelayMax: 20},
		`{"method": "decoy", "sni": "a.com"}`: {Method: "decoy", Sni: []string{"a.com"}, DelayMin: 30, DelayMax: 30, Margin: 2},
		`{"method": "decoy", "sni": "a.com", "ttl": "auto", "margin": 4, "fingerprint": "Firefox"}`: {Method: "decoy", Sni: []string{"a.com"}, DelayMin: 30, DelayMax: 30, Margin: 4, Fingerprint: "firefox"},
		`{"method": "decoy", "sni": "a.com", "ttl": 12, "delay": "50-60"}`:                          {Method: "decoy", Sni: []string{"a.com"}, DelayMin: 50, DelayMax: 60, Ttl: 12, Margin: 2},
		`{"method": "decoy", "sni": "a.com", "ttl": "12"}`:                                          {Method: "decoy", Sni: []string{"a.com"}, DelayMin: 30, DelayMax: 30, Ttl: 12, Margin: 2},
		`{"method": "ghost", "sni": ["a.com", "b.com"], "delay": "120-200", "strict": true}`:        {Method: "ghost", Sni: []string{"a.com", "b.com"}, DelayMin: 120, DelayMax: 200, Strict: true},
		`{"sni": "a.com, b.com", "delay": 5}`:                                                       {Method: "ghost", Sni: []string{"a.com", "b.com"}, DelayMin: 5, DelayMax: 5},
	} {
		got, err := buildSpoof(t, `{"network": "ws", "security": "tls", "tlsSettings": {"sniSpoof": `+spoof+`}}`)
		if err != nil {
			t.Error(spoof, ": ", err)
		} else if !proto.Equal(got, want) {
			t.Error(spoof, ": ", got)
		}
	}
	if got, err := buildSpoof(t, `{"security": "tls", "tlsSettings": {}}`); err != nil || got != nil {
		t.Error("set without being asked for: ", got, err)
	}
}

func TestSniSpoofRefused(t *testing.T) {
	const ok = `"sniSpoof": {"sni": "a.com"}`
	for stream, want := range map[string]string{
		`{"security": "tls", "tlsSettings": {"sniSpoof": {}}}`:                                                                                                                 `empty "sni"`,
		`{"security": "tls", "tlsSettings": {"sniSpoof": {"sni": "a_b"}}}`:                                                                                                     `invalid "sni"`,
		`{"security": "tls", "tlsSettings": {"sniSpoof": {"sni": "a..com"}}}`:                                                                                                  `invalid "sni"`,
		`{"security": "tls", "tlsSettings": {"sniSpoof": {"sni": "a.com", "method": "x"}}}`:                                                                                    `unknown "method"`,
		`{"security": "tls", "tlsSettings": {"sniSpoof": {"sni": "a.com", "delay": 0}}}`:                                                                                       `"delay" must be`,
		`{"security": "tls", "tlsSettings": {"sniSpoof": {"sni": "a.com", "ttl": 9}}}`:                                                                                         `are for the method "decoy"`,
		`{"security": "tls", "tlsSettings": {"sniSpoof": {"sni": "a.com", "method": "decoy", "ttl": 0}}}`:                                                                      `"ttl" must be`,
		`{"security": "tls", "tlsSettings": {"sniSpoof": {"sni": "a.com", "method": "decoy", "ttl": 256}}}`:                                                                    `"ttl" must be`,
		`{"security": "tls", "tlsSettings": {"sniSpoof": {"sni": "a.com", "method": "decoy", "ttl": 9, "margin": 2}}}`:                                                         `"margin" only`,
		`{"security": "tls", "tlsSettings": {"sniSpoof": {"sni": "a.com", "method": "decoy", "margin": 0}}}`:                                                                   `"margin" must be`,
		`{"security": "tls", "tlsSettings": {"sniSpoof": {"sni": "a.com", "method": "decoy", "fingerprint": "unsafe"}}}`:                                                       `invalid "fingerprint"`,
		`{"security": "tls", "tlsSettings": {"fingerprint": "unsafe", ` + ok + `}}`:                                                                                            `"fingerprint"`,
		`{"security": "tls", "tlsSettings": {` + ok + `}, "sockopt": {"tcpFastOpen": true}}`:                                                                                   `"tcpFastOpen"`,
		`{"security": "tls", "tlsSettings": {` + ok + `}, "sockopt": {"tcpMptcp": true}}`:                                                                                      `"tcpMptcp"`,
		`{"security": "tls", "tlsSettings": {` + ok + `}, "finalmask": {"tcp": [{"type": "fragment", "settings": {"packets": "tlshello", "length": "10-20", "delay": "1"}}]}}`: `finalmask`,
	} {
		if _, err := buildSpoof(t, stream); err == nil || !strings.Contains(err.Error(), want) {
			t.Error(stream, ": ", err)
		}
	}
}
