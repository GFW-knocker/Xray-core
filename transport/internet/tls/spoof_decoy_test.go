package tls

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/GFW-knocker/Xray-core/common"
	"github.com/GFW-knocker/Xray-core/common/errors"
	utls "github.com/refraction-networking/utls"
)

func decoyConfig(strict bool) *Config {
	config := spoofConfig(strict)
	config.SniSpoof.Method = SpoofDecoy
	config.SniSpoof.Ttl = 9
	return config
}

// captureDecoys restores the sender after a test that replaces it.
func captureDecoys(t *testing.T) {
	sendDecoyBytes = func(raw syscall.RawConn, decoy, real []byte, ttl int, ipv6 bool, pause func() error) (bool, error) {
		return true, errors.New("not captured")
	}
	t.Cleanup(func() { sendDecoyBytes = sendDecoy })
}

// TestSpoofDecoyHandshake checks both streams for every fingerprint, and that a server
// takes the real one.
func TestSpoofDecoyHandshake(t *testing.T) {
	captureDecoys(t)
	for name, id := range fingerprints() {
		t.Run(name, func(t *testing.T) {
			run := func(config *Config, websocket bool) (string, error) {
				client, server := pair(t)
				names := make(chan string, 1)
				var decoy, first []byte
				sendDecoyBytes = func(_ syscall.RawConn, d, real []byte, ttl int, _ bool, _ func() error) (bool, error) {
					if ttl != 9 {
						t.Error("ttl ", ttl)
					}
					decoy, first = d, real
					_, err := client.Write(real)
					return false, err
				}
				conn, err := config.SpoofSNI(context.Background(), client, nil)
				common.Must(err)
				u := UClient(conn, config.GetTLSConfig(), id).(*UConn)
				handshake := u.HandshakeContext
				if websocket {
					handshake = u.WebsocketHandshakeContext
				}
				if err := echo(t, u, handshake, tlsServer(server, names)); err != nil {
					return "", err
				}
				if config.SniSpoof != nil {
					if len(decoy) != len(first) || len(decoy) > maxDecoyRecord {
						t.Error("lengths ", len(decoy), " ", len(first))
					}
					if names := serverNames(t, decoy); !slices.Equal(names, []string{shownName}) {
						t.Error("the decoy has ", names)
					}
					// two whole records, neither with the whole name
					at := bytes.NewReader(first)
					for range 2 {
						if record := readRecord(t, at); bytes.Contains(record, []byte(realName)) {
							t.Error("a record has the whole name")
						}
					}
					if at.Len() != 0 {
						t.Error("the first part doesn't end with a record: ", at.Len())
					}
				}
				return <-names, nil
			}
			plain := decoyConfig(true)
			plain.SniSpoof = nil
			if _, err := run(plain, false); err != nil {
				t.Skip("fails without sniSpoof too: ", err)
			}
			for _, websocket := range []bool{false, true} {
				got, err := run(decoyConfig(true), websocket)
				if err != nil {
					t.Error("websocket ", websocket, ": ", err)
				} else if got != realName {
					t.Error("websocket ", websocket, ": the server got ", got)
				}
			}
		})
	}
}

func TestSpoofDecoyKeepsPostQuantum(t *testing.T) {
	client, _ := pair(t)
	config := decoyConfig(true)
	conn, err := config.SpoofSNI(context.Background(), client, nil)
	common.Must(err)
	u := UClient(conn, config.GetTLSConfig(), &utls.HelloChrome_Auto).(*UConn)
	common.Must(u.spoof.prepare(u.UConn))
	if !slices.ContainsFunc(u.HandshakeState.Hello.KeyShares, func(s utls.KeyShare) bool { return s.Group == utls.X25519MLKEM768 }) {
		t.Error("lost the post-quantum key share")
	}
}

func TestSpoofDecoyFailure(t *testing.T) {
	captureDecoys(t)
	for _, test := range []struct{ strict, fresh, ok bool }{{true, true, false}, {false, true, true}, {false, false, false}} {
		sendDecoyBytes = func(syscall.RawConn, []byte, []byte, int, bool, func() error) (bool, error) {
			return test.fresh, errors.New("test")
		}
		client, server := pair(t)
		config := decoyConfig(test.strict)
		conn, err := config.SpoofSNI(context.Background(), client, nil)
		common.Must(err)
		u := UClient(conn, config.GetTLSConfig(), &utls.HelloFirefox_Auto).(*UConn)
		if err := echo(t, u, u.HandshakeContext, tlsServer(server, make(chan string, 1))); (err == nil) != test.ok {
			t.Errorf("%+v: %v", test, err)
		}
		client.Close()
	}
}

func TestSpoofDecoyTooFewHops(t *testing.T) {
	client, server := pair(t)
	config := decoyConfig(true)
	config.SniSpoof.Ttl = 0
	config.SniSpoof.Margin = 2
	conn, err := config.SpoofSNI(context.Background(), client, nil)
	common.Must(err)
	u := UClient(conn, config.GetTLSConfig(), &utls.HelloFirefox_Auto).(*UConn)
	if err := u.HandshakeContext(context.Background()); err == nil {
		t.Error("the loopback has no hops to use")
	}
	server.SetReadDeadline(time.Now().Add(time.Second))
	if n, _ := server.Read(make([]byte, 1)); n != 0 {
		t.Error("strict, but sent something")
	}
}

func TestSpoofDecoyTooHigh(t *testing.T) {
	captureDecoys(t)
	sendDecoyBytes = func(_ syscall.RawConn, _, _ []byte, ttl int, _ bool, _ func() error) (bool, error) {
		return false, ttlTooHigh(ttl)
	}
	client, server := pair(t)
	config := decoyConfig(true)
	conn, err := config.SpoofSNI(context.Background(), client, nil)
	common.Must(err)
	u := UClient(conn, config.GetTLSConfig(), &utls.HelloFirefox_Auto).(*UConn)
	if err := echo(t, u, u.HandshakeContext, tlsServer(server, make(chan string, 1))); !strings.Contains(err.Error(), "the TTL 9 is too high") {
		t.Error(err)
	}
}

func TestSplitRecord(t *testing.T) {
	record := []byte{0x16, 3, 1, 0, 5, 'a', 'b', 'c', 'd', 'e'}
	if got := splitRecord(record, 1, 3); !bytes.Equal(got, []byte{0x16, 3, 1, 0, 1, 'a', 0x16, 3, 1, 0, 2, 'b', 'c', 0x16, 3, 1, 0, 2, 'd', 'e'}) {
		t.Errorf("%x", got)
	}
}
