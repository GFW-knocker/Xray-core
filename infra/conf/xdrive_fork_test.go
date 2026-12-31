package conf_test

import (
	"encoding/json"
	"testing"

	. "github.com/GFW-knocker/Xray-core/infra/conf"
	"github.com/GFW-knocker/Xray-core/transport/internet/xdrive"
)

func TestXDriveLegacySettings(t *testing.T) {
	build := func(s string) (*xdrive.Config, error) {
		c := new(XDriveConfig)
		if err := json.Unmarshal([]byte(s), c); err != nil {
			t.Fatal(err)
		}
		m, err := c.Build()
		if err != nil {
			return nil, err
		}
		return m.(*xdrive.Config), nil
	}
	for _, c := range []struct{ name, json, endpoint, prefix, region string }{
		{"path style", `{"service":"s3","remoteFolder":"a/b/","secrets":["k","s"],"s3":{"endpoint":"https://s3.example.org","region":"r1","bucket":"box"}}`, "https://s3.example.org/box", "a/b/", "r1"},
		{"path style and a gateway path", `{"service":"s3","remoteFolder":"a","secrets":["k","s"],"s3":{"endpoint":"https://s3.example.org:9000/gw/","bucket":"box","pathStyle":true}}`, "https://s3.example.org:9000/gw/box", "a", ""},
		{"virtual host", `{"service":"s3","remoteFolder":"a","secrets":["k","s"],"s3":{"endpoint":"https://s3.example.org:9000","bucket":"box","pathStyle":false}}`, "https://box.s3.example.org:9000", "a", ""},
		{"today's", `{"service":"s3","endpoint":"https://s3.example.org/box","secrets":["k","s"],"s3":{"prefix":"p","region":"r1"}}`, "https://s3.example.org/box", "p", "r1"},
	} {
		got, err := build(c.json)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if got.Endpoint != c.endpoint || got.S3.GetPrefix() != c.prefix || got.S3.GetRegion() != c.region {
			t.Errorf("%s: %q %q %q", c.name, got.Endpoint, got.S3.GetPrefix(), got.S3.GetRegion())
		}
	}
	for name, s := range map[string]string{
		"both":            `{"service":"s3","endpoint":"https://s3.example.org/box","remoteFolder":"a","secrets":["k","s"],"s3":{"endpoint":"https://s3.example.org","bucket":"box"}}`,
		"no bucket":       `{"service":"s3","remoteFolder":"a","secrets":["k","s"],"s3":{"endpoint":"https://s3.example.org"}}`,
		"no folder":       `{"service":"s3","secrets":["k","s"],"s3":{"endpoint":"https://s3.example.org","bucket":"box"}}`,
		"slash in bucket": `{"service":"s3","remoteFolder":"a","secrets":["k","s"],"s3":{"endpoint":"https://s3.example.org","bucket":"a/b"}}`,
		"IP virtual host": `{"service":"s3","remoteFolder":"a","secrets":["k","s"],"s3":{"endpoint":"https://192.0.2.1","bucket":"box","pathStyle":false}}`,
	} {
		if _, err := build(s); err == nil {
			t.Error(name, ": no error")
		}
	}
	if got, err := build(`{"service":"Google Drive","remoteFolder":"f","secrets":["a","b","c"]}`); err != nil || got.Service != "google-drive" || got.Endpoint != "f" {
		t.Errorf("Google Drive: %v %v", got, err)
	}
}
