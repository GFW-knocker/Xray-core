package conf_test

import (
	"encoding/json"
	"testing"

	. "github.com/GFW-knocker/Xray-core/infra/conf"
	"github.com/GFW-knocker/Xray-core/proxy/freedom"
	"google.golang.org/protobuf/proto"
)

func TestFreedomFakeHost2(t *testing.T) {
	for _, c := range []struct {
		fragment string
		want     *freedom.Fragment // nil if it is refused
	}{
		{`{"packets":"fakehost2","host1_domain":"a.example"}`, &freedom.Fragment{FakeHost2: true, Host1Domain: "a.example", FirstRequest: "/cdn-cgi/trace"}},
		{`{"packets":"FakeHost2","host1_domain":"a.example:8080","firstRequest":"/x?y=1"}`, &freedom.Fragment{FakeHost2: true, Host1Domain: "a.example:8080", FirstRequest: "/x?y=1"}},
		{`{"packets":"fakehost2","host1_domain":"a.example","firstRequest":"none"}`, &freedom.Fragment{FakeHost2: true, Host1Domain: "a.example"}},
		// what other modes use is ignored
		{`{"packets":"fakehost2","length":"10-20","interval":"10-20","batch":"1-2","maxSplit":"3","host1_header":"Host : ","host1_domain":"a.example","host2_header":"Host:   ","host2_domain":"b.example"}`, &freedom.Fragment{FakeHost2: true, Host1Domain: "a.example", FirstRequest: "/cdn-cgi/trace"}},
		{`{"packets":"fakehost2","length":"x","interval":"-1","host1_domain":"a.example"}`, &freedom.Fragment{FakeHost2: true, Host1Domain: "a.example", FirstRequest: "/cdn-cgi/trace"}},
		{`{"packets":"fakehost2"}`, nil},
		{`{"packets":"fakehost2","host1_domain":"a.example\r\nX: y"}`, nil},
		{`{"packets":"fakehost2","host1_domain":"http://a.example"}`, nil},
		{`{"packets":"fakehost2","host1_domain":"a.example","firstRequest":"x"}`, nil},
		{`{"packets":"fakehost2","host1_domain":"a.example","firstRequest":"/x y"}`, nil},
	} {
		config := new(FreedomConfig)
		if err := json.Unmarshal([]byte(`{"fragment":`+c.fragment+`}`), config); err != nil {
			t.Fatal(err)
		}
		message, err := config.Build()
		if (err == nil) != (c.want != nil) {
			t.Error(c.fragment, ": ", err)
			continue
		}
		if err == nil && !proto.Equal(message.(*freedom.Config).Fragment, c.want) {
			t.Error(c.fragment, ": ", message.(*freedom.Config).Fragment)
		}
	}
}

func TestFreedomFirstRequestIgnored(t *testing.T) {
	for _, packets := range []string{"fakehost", "tlshello", "1-3", ""} {
		build := func(more string) *freedom.Fragment {
			config := new(FreedomConfig)
			if err := json.Unmarshal([]byte(`{"fragment":{"packets":"`+packets+`","length":"1-2","interval":"3"`+more+`}}`), config); err != nil {
				t.Fatal(err)
			}
			message, err := config.Build()
			if err != nil {
				t.Fatal(packets, ": ", err)
			}
			return message.(*freedom.Config).Fragment
		}
		if with, without := build(`,"firstRequest":"/x"`), build(""); !proto.Equal(with, without) {
			t.Error(packets, ": ", with, " is not ", without)
		}
	}
}
