package conf_test

import (
	"encoding/json"
	"testing"

	"github.com/GFW-knocker/Xray-core/common"
	. "github.com/GFW-knocker/Xray-core/infra/conf"
	"github.com/GFW-knocker/Xray-core/transport/internet"
	"google.golang.org/protobuf/proto"
)

func TestTCPReset(t *testing.T) {
	for text, want := range map[string]*internet.TcpReset{
		`{}`:                 nil,
		`{"tcpReset": null}`: nil,
		`{"tcpReset": {}}`:   {Method: "ttl", KeepAlive: 5},
		`{"tcpReset": {"method": "TTL", "ttl": "auto", "strict": true, "keepAlive": 7}, "interface": "eth0"}`: {Method: "ttl", Strict: true, KeepAlive: 7},
		`{"tcpReset": {"ttl": 11}}`:       {Method: "ttl", Ttl: 11, KeepAlive: 5},
		`{"tcpReset": {"method": "seq"}}`: {Method: "seq", KeepAlive: 5},
	} {
		config := new(SocketConfig)
		common.Must(json.Unmarshal([]byte(text), config))
		built, err := config.Build()
		if err != nil {
			t.Error(text, ": ", err)
		} else if !proto.Equal(built.TcpReset, want) {
			t.Error(text, ": ", built.TcpReset)
		}
	}
	for _, text := range []string{
		`{"tcpReset": {"method": "md5"}}`,
		`{"tcpReset": {"ttl": 0}}`,
		`{"tcpReset": {"ttl": 256}}`,
		`{"tcpReset": {"method": "seq", "ttl": 9}}`,
		`{"tcpReset": {"keepAlive": 0}}`,
		`{"tcpReset": {}, "dialerProxy": "a"}`,
		`{"tcpReset": {}, "tcpFastOpen": true}`,
		`{"tcpReset": {}, "tcpMptcp": true}`,
		`{"tcpReset": {}, "tcpMaxSeg": 1300}`,
	} {
		config := new(SocketConfig)
		if err := json.Unmarshal([]byte(text), config); err != nil {
			continue
		}
		if _, err := config.Build(); err == nil {
			t.Error("took ", text)
		}
	}
}
