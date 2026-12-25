package conf_test

import (
	"encoding/json"
	"testing"

	"github.com/GFW-knocker/Xray-core/common"
	core "github.com/GFW-knocker/Xray-core/core"
	. "github.com/GFW-knocker/Xray-core/infra/conf"
	jvlessoutbound "github.com/GFW-knocker/Xray-core/proxy/jvless/outbound"
	jvmessoutbound "github.com/GFW-knocker/Xray-core/proxy/jvmess/outbound"
	mvlessoutbound "github.com/GFW-knocker/Xray-core/proxy/mvless/outbound"
	"github.com/GFW-knocker/Xray-core/proxy/vless"
	vlessoutbound "github.com/GFW-knocker/Xray-core/proxy/vless/outbound"
	vmessoutbound "github.com/GFW-knocker/Xray-core/proxy/vmess/outbound"
	"google.golang.org/protobuf/proto"
)

func buildOutbound(protocol, settings, extra string) (*core.OutboundHandlerConfig, error) {
	c := new(OutboundDetourConfig)
	if err := json.Unmarshal([]byte(`{"protocol": "`+protocol+`", "settings": `+settings+extra+`}`), c); err != nil {
		return nil, err
	}
	return c.Build()
}

// The nested settings MahsaNG writes have to build exactly what the flat ones do.
func TestNestedOutboundEqualsFlat(t *testing.T) {
	const id = `27848739-7e62-4138-9fd3-098a63964b6b`
	vlessFlat := `{"address": "example.com", "port": 443, "id": "` + id + `", "encryption": "none", "level": 1, "email": "a@b.c"}`
	vlessNested := `{"vnext": [{"address": "example.com", "port": 443, "users": [{"id": "` + id + `", "encryption": "none", "level": 1, "email": "a@b.c", "security": "auto", "alterId": 0}]}]}`
	vmessFlat := `{"address": "1.2.3.4", "port": 80, "id": "` + id + `", "security": "aes-128-gcm", "level": 8}`
	vmessNested := `{"vnext": [{"address": "1.2.3.4", "port": 80, "users": [{"id": "` + id + `", "security": "aes-128-gcm", "level": 8, "alterId": 0}]}], "address": null}`
	trojanFlat := `{"address": "example.com", "port": 443, "password": "pw", "level": 8}`
	trojanNested := `{"servers": [{"address": "example.com", "port": 443, "password": "pw", "level": 8, "method": "chacha20-poly1305", "ota": false}]}`
	userFlat := `{"address": "127.0.0.1", "port": 1080, "user": "u", "pass": "p", "level": 8}`
	userNested := `{"servers": [{"address": "127.0.0.1", "port": 1080, "users": [{"user": "u", "pass": "p", "level": 8}]}]}`

	for _, c := range []struct{ protocol, flat, nested string }{
		{"vless", vlessFlat, vlessNested},
		{"mvless", vlessFlat, vlessNested},
		{"jvless", vlessFlat, vlessNested},
		{"vmess", vmessFlat, vmessNested},
		{"jvmess", vmessFlat, vmessNested},
		{"trojan", trojanFlat, trojanNested},
		{"jtrojan", trojanFlat, trojanNested},
		{
			"shadowsocks", `{"address": "::1", "port": 8388, "method": "aes-256-gcm", "password": "pw", "level": 8}`,
			`{"servers": [{"address": "::1", "port": 8388, "method": "aes-256-gcm", "password": "pw", "level": 8}]}`,
		},
		{
			"shadowsocks", `{"address": "::1", "port": 8388, "method": "2022-blake3-aes-128-gcm", "password": "MTIzNDU2Nzg5MDEyMzQ1Ng=="}`,
			`{"servers": [{"address": "::1", "port": 8388, "method": "2022-blake3-aes-128-gcm", "password": "MTIzNDU2Nzg5MDEyMzQ1Ng=="}]}`,
		},
		{"socks", userFlat, userNested},
		{"http", userFlat, userNested},
		{"socks", `{"address": "127.0.0.1", "port": 1080}`, `{"servers": [{"address": "127.0.0.1", "port": 1080}]}`},
		{"socks", `{"address": "127.0.0.1", "port": 1080}`, `{"servers": [{"address": "127.0.0.1", "port": 1080, "users": null}]}`},
		// a flat address wins, and a null nested field is no field
		{"vless", vlessFlat, vlessFlat[:len(vlessFlat)-1] + `, "vnext": null}`},
		{"vless", vlessFlat, vlessFlat[:len(vlessFlat)-1] + `, "vnext": []}`},
	} {
		flat, err := buildOutbound(c.protocol, c.flat, "")
		if err != nil {
			t.Fatal(c.protocol, " flat: ", err)
		}
		nested, err := buildOutbound(c.protocol, c.nested, "")
		if err != nil {
			t.Fatal(c.protocol, " nested: ", err)
		}
		if !proto.Equal(flat, nested) {
			t.Errorf("%s: nested settings differ from flat:\n%v\n%v", c.protocol, nested, flat)
		}
	}
}

func TestNestedOutboundRejected(t *testing.T) {
	user := `{"id": "27848739-7e62-4138-9fd3-098a63964b6b", "encryption": "none"}`
	for _, c := range []struct{ protocol, settings string }{
		{"vless", `{}`},
		{"vless", `{"vnext": []}`},
		{"vless", `{"vnext": [{"address": "a.com", "port": 1, "users": []}]}`},
		{"vless", `{"vnext": [{"address": "a.com", "port": 1, "users": [` + user + `, ` + user + `]}]}`},
		{"vless", `{"vnext": [{"port": 1, "users": [` + user + `]}]}`},
		{"vless", `{"vnext": [{"address": "a.com", "port": 1, "users": [` + user + `]}, {"address": "b.com", "port": 1, "users": [` + user + `]}]}`},
		{"vmess", `{}`},
		{"trojan", `{"servers": [{"address": "a.com", "port": 1}]}`},
		{"trojan", `{}`},
		{"socks", `{"servers": [{"address": "a.com", "port": 1, "users": [{"user": "a"}, {"user": "b"}]}]}`},
	} {
		if _, err := buildOutbound(c.protocol, c.settings, ""); err == nil {
			t.Errorf("%s accepted %s", c.protocol, c.settings)
		}
	}
}

func TestLegacyMux(t *testing.T) {
	const settings = `{"address": "example.com", "port": 443, "id": "27848739-7e62-4138-9fd3-098a63964b6b", "encryption": "none"}`
	build := func(protocol, settings, extra string) *vless.Multiplex {
		t.Helper()
		h, err := buildOutbound(protocol, settings, extra)
		if err != nil {
			t.Fatal(protocol, extra, ": ", err)
		}
		c, err := h.ProxySettings.GetInstance()
		common.Must(err)
		switch c := c.(type) {
		case *vlessoutbound.Config:
			return c.Multiplex
		case *jvlessoutbound.Config:
			return c.Multiplex
		case *vmessoutbound.Config:
			return c.Multiplex
		case *jvmessoutbound.Config:
			return c.Multiplex
		case *mvlessoutbound.Config:
			if c.Multiplex == nil {
				return nil
			}
			return &vless.Multiplex{
				MaxInnerConns: c.Multiplex.MaxInnerConns, XudpMaxInnerConns: c.Multiplex.XudpMaxInnerConns,
				MaxReuseTimes: c.Multiplex.MaxReuseTimes, XudpMaxReuseTimes: c.Multiplex.XudpMaxReuseTimes,
				XudpProxyUDP443: c.Multiplex.XudpProxyUDP443,
			}
		}
		t.Fatalf("unexpected %T", c)
		return nil
	}

	for _, protocol := range []string{"vless", "jvless", "mvless", "vmess", "jvmess"} {
		for _, c := range []struct {
			mux  string
			want *vless.Multiplex
		}{
			{`null`, nil},
			{`{"enabled": false, "concurrency": -1}`, nil},
			{`{"enabled": true}`, &vless.Multiplex{MaxInnerConns: 8, MaxReuseTimes: 1024, XudpMaxReuseTimes: 1024, XudpProxyUDP443: "reject"}},
			{`{"enabled": true, "concurrency": 4, "xudpConcurrency": 16, "xudpProxyUDP443": "allow"}`, &vless.Multiplex{MaxInnerConns: 4, XudpMaxInnerConns: 16, MaxReuseTimes: 1024, XudpMaxReuseTimes: 1024, XudpProxyUDP443: "allow"}},
			{`{"enabled": true, "concurrency": -1, "xudpConcurrency": 16}`, &vless.Multiplex{MaxInnerConns: -1, XudpMaxInnerConns: 16, MaxReuseTimes: 1024, XudpMaxReuseTimes: 1024, XudpProxyUDP443: "reject"}},
		} {
			if got := build(protocol, settings, `, "mux": `+c.mux); !proto.Equal(got, c.want) {
				t.Errorf("%s mux %s: got %v, want %v", protocol, c.mux, got, c.want)
			}
		}
	}

	// the new setting wins
	both := settings[:len(settings)-1] + `, "multiplex": {"maxInnerConns": 3}}`
	if got := build("vless", both, `, "mux": {"enabled": true, "concurrency": 9}`); got.GetMaxInnerConns() != 3 {
		t.Errorf("settings.multiplex did not win: %v", got)
	}
	// protocols without multiplex still build
	if _, err := buildOutbound("trojan", `{"address": "a.com", "port": 1, "password": "p"}`, `, "mux": {"enabled": true, "concurrency": 8}`); err != nil {
		t.Error(err)
	}
	if _, err := buildOutbound("vless", settings, `, "mux": {"enabled": true, "xudpProxyUDP443": "x"}`); err == nil {
		t.Error("bad xudpProxyUDP443 accepted")
	}
	if _, err := buildOutbound("vless", settings[:len(settings)-1]+`, "multiplex": {"maxInnerConns": -1}}`, ""); err == nil {
		t.Error("negative settings.multiplex accepted")
	}
}
