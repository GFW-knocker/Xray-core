package conf_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"

	"github.com/GFW-knocker/Xray-core/infra/conf"
	"github.com/GFW-knocker/Xray-core/proxy/masque"
)

func masquePublicKey(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, err := masque.MarshalPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return public
}

func TestMasqueInbound(t *testing.T) {
	private, _ := json.Marshal(p256PEM(t))
	public := masquePublicKey(t)
	for name, c := range map[string]struct {
		settings, problem string
		h3, h2            bool
	}{
		"both":           {`"clients":[{"publicKey":"` + public + `","email":"a","level":1}]`, "", true, true},
		"users":          {`"users":[{"publicKey":"` + public + `","email":"a","level":1}],"transport":"H3"`, "", true, false},
		"h2":             {`"clients":[{"publicKey":"` + public + `","email":"a","level":1}],"transport":"h2","mtu":1400,"address":["10.0.0.2/24"]`, "", false, true},
		"bad transport":  {`"transport":"h1"`, "transport", false, false},
		"bad public key": {`"clients":[{"publicKey":"abc","email":"joe"}]`, "joe", false, false},
		"bad address":    {`"address":["10.0.0.0.1"]`, "address", false, false},
		"bad mtu":        {`"mtu":1000`, "mtu", false, false},
	} {
		inbound := new(conf.InboundDetourConfig)
		if err := json.Unmarshal([]byte(`{"protocol":"masque","port":443,"settings":{"privateKey":`+string(private)+`,`+c.settings+`}}`), inbound); err != nil {
			t.Fatal(name, err)
		}
		built, err := inbound.Build()
		if c.problem != "" {
			if err == nil || !strings.Contains(err.Error(), c.problem) {
				t.Errorf("%s: got %v", name, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		settings, err := built.ProxySettings.GetInstance()
		if err != nil {
			t.Fatal(name, err)
		}
		config := settings.(*masque.ServerConfig)
		if config.H3 != c.h3 || config.H2 != c.h2 || len(config.Users) != 1 || config.Users[0].Email != "a" || config.Users[0].Level != 1 {
			t.Errorf("%s: built %v", name, config)
		}
	}
}
