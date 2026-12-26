package tls

import (
	"context"
	gotls "crypto/tls"
	"encoding/binary"
	"io"
	gonet "net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/GFW-knocker/Xray-core/common"
	"github.com/GFW-knocker/Xray-core/common/net"
	"github.com/GFW-knocker/Xray-core/common/protocol/tls/cert"
	utls "github.com/refraction-networking/utls"
)

const (
	realName  = "real.example.com"
	shownName = "shown.example.org"
)

func spoofConfig(strict bool) *Config {
	return &Config{
		ServerName:    realName,
		AllowInsecure: true,
		SniSpoof:      &SniSpoof{Method: SpoofGhost, Sni: []string{shownName}, Strict: strict, DelayMin: 10, DelayMax: 10},
	}
}

// pair returns a connected pair of TCP sockets on the loopback.
func pair(t *testing.T) (client, server net.Conn) {
	t.Helper()
	listener, err := gonet.Listen("tcp", "127.0.0.1:0")
	common.Must(err)
	defer listener.Close()
	client, err = gonet.Dial("tcp", listener.Addr().String())
	common.Must(err)
	server, err = listener.Accept()
	common.Must(err)
	t.Cleanup(func() { client.Close(); server.Close() })
	return client, server
}

func readRecord(t *testing.T, conn io.Reader) []byte {
	t.Helper()
	record := make([]byte, recordHeader)
	if _, err := io.ReadFull(conn, record); err != nil {
		t.Fatal(err)
	}
	record = append(record, make([]byte, binary.BigEndian.Uint16(record[3:]))...)
	if _, err := io.ReadFull(conn, record[recordHeader:]); err != nil {
		t.Fatal(err)
	}
	return record
}

// serverNames parses a ClientHello record as strictly as a parser can: every
// length has to fit. It returns the names of all its server_name extensions.
func serverNames(t *testing.T, record []byte) (names []string) {
	t.Helper()
	hello := record[recordHeader:]
	at, _, err := helloExtensions(hello)
	if err != nil {
		t.Fatal(err)
	}
	if end := at + int(binary.BigEndian.Uint16(hello[at-2:])); end != len(hello) {
		t.Fatalf("the extensions end at %d of %d", end, len(hello))
	}
	for at < len(hello) {
		id, size := binary.BigEndian.Uint16(hello[at:]), int(binary.BigEndian.Uint16(hello[at+2:]))
		if id == extServerName {
			names = append(names, string(hello[at+9:at+4+size]))
		}
		at += 4 + size
	}
	return names
}

func fingerprints() map[string]*utls.ClientHelloID {
	all := map[string]*utls.ClientHelloID{}
	for _, m := range []map[string]*utls.ClientHelloID{PresetFingerprints, ModernFingerprints, OtherFingerprints} {
		for name, id := range m {
			if id != nil && name != "hellogolang" {
				all[name] = id
			}
		}
	}
	return all
}

func TestSpoofGhostInline(t *testing.T) {
	for name, id := range fingerprints() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			client, server := pair(t)
			config := spoofConfig(true)
			if err := UClient(client, config.GetTLSConfig(), id).(*UConn).BuildHandshakeState(); err != nil {
				t.Skip("fails without sniSpoof too: ", err)
			}
			common.Must(keepGhosts(server.(*net.TCPConn)))
			conn, err := config.SpoofSNI(context.Background(), client, nil)
			common.Must(err)
			go UClient(conn, config.GetTLSConfig(), id).(*UConn).HandshakeContext(context.Background())
			server.SetReadDeadline(time.Now().Add(10 * time.Second))

			hello := readRecord(t, server)
			if len(hello) > maxGhostRecord {
				t.Error("too long for a segment: ", len(hello))
			}
			if names := serverNames(t, hello); !slices.Equal(names, []string{shownName}) {
				t.Error("unexpected names: ", names)
			}
			if next := readRecord(t, server); !slices.Equal(next, ghostTail) {
				t.Errorf("the next record is %x", next)
			}
		})
	}
}

func tlsServer(server net.Conn, names chan<- string, versions ...uint16) *gotls.Conn {
	c, _ := cert.MustGenerate(nil, cert.DNSNames(realName))
	certPEM, keyPEM := c.ToPEM()
	pair, err := gotls.X509KeyPair(certPEM, keyPEM)
	common.Must(err)
	config := &gotls.Config{
		Certificates: []gotls.Certificate{pair},
		GetConfigForClient: func(hello *gotls.ClientHelloInfo) (*gotls.Config, error) {
			names <- hello.ServerName
			return nil, nil
		},
	}
	if len(versions) > 0 {
		config.MaxVersion = versions[0]
	}
	return gotls.Server(server, config)
}

// echo completes a handshake through dial and sends some data both ways.
func echo(t *testing.T, conn Interface, handshake func(context.Context) error, server *gotls.Conn) error {
	t.Helper()
	go func() {
		io.Copy(server, server)
	}()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := handshake(context.Background()); err != nil {
		return err
	}
	sent := strings.Repeat("0123456789", 5000)
	go io.WriteString(conn, sent)
	got := make([]byte, len(sent))
	if _, err := io.ReadFull(conn, got); err != nil {
		return err
	}
	if string(got) != sent {
		t.Error("the data came back changed")
	}
	return nil
}

func TestSpoofGhostHandshake(t *testing.T) {
	for name, id := range fingerprints() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			run := func(config *Config, websocket bool) (string, error) {
				client, server := pair(t)
				names := make(chan string, 1)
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
				return <-names, nil
			}
			plain := spoofConfig(true)
			plain.SniSpoof = nil
			if _, err := run(plain, false); err != nil {
				t.Skip("fails without sniSpoof too: ", err)
			}
			for _, websocket := range []bool{false, true} {
				got, err := run(spoofConfig(true), websocket)
				if err != nil {
					t.Error("websocket ", websocket, ": ", err)
				} else if got != realName {
					t.Error("websocket ", websocket, ": the server got ", got)
				}
			}
		})
	}
}

func TestSpoofGhostTLS12(t *testing.T) {
	client, server := pair(t)
	names := make(chan string, 1)
	config := spoofConfig(true)
	conn, err := config.SpoofSNI(context.Background(), client, nil)
	common.Must(err)
	u := UClient(conn, config.GetTLSConfig(), &utls.HelloChrome_Auto).(*UConn)
	common.Must(echo(t, u, u.HandshakeContext, tlsServer(server, names, gotls.VersionTLS12)))
	if v := u.ConnectionState().Version; v != gotls.VersionTLS12 {
		t.Error("version ", v)
	}
}

func TestSpoofNoPostQuantum(t *testing.T) {
	config := spoofConfig(true)
	client, _ := pair(t)
	u := UClient(client, config.GetTLSConfig(), &utls.HelloChrome_Auto).(*UConn)
	common.Must(u.BuildHandshakeState())
	if len(u.HandshakeState.Hello.Raw) < 1300 {
		t.Fatal("the fingerprint has no post-quantum key share to drop")
	}
	_, err := planGhost(u.UConn, shownName)
	common.Must(err)
	for _, share := range u.HandshakeState.Hello.KeyShares {
		if share.Group == utls.X25519MLKEM768 {
			t.Error("still has the key share")
		}
	}
	if slices.Contains(u.HandshakeState.Hello.SupportedCurves, utls.X25519MLKEM768) {
		t.Error("still offers the group, the server may ask for it")
	}
}

func TestSpoofLongestName(t *testing.T) {
	name := strings.Repeat("a23456789.", MaxSpoofName/10-1) + "exampl.com"
	if len(name) != MaxSpoofName || len(ghostCarrier(name, 0)) > 255 {
		t.Fatal(len(name), len(ghostCarrier(name, 0)))
	}
}

func TestSpoofUnusableConn(t *testing.T) {
	a, b := gonet.Pipe()
	defer b.Close()
	conn, err := spoofConfig(false).SpoofSNI(context.Background(), a, nil)
	if err != nil || conn != a {
		t.Error("not strict: should go on without: ", err)
	}
	if _, err := spoofConfig(true).SpoofSNI(context.Background(), a, nil); err == nil {
		t.Error("strict: should fail")
	}
	if _, err := a.Write([]byte{1}); err == nil {
		t.Error("strict: should close the connection")
	}
}

// TestSpoofUnshaped covers a hello that can't be shaped, here one with only a
// post-quantum key share.
func TestSpoofUnshaped(t *testing.T) {
	for _, strict := range []bool{true, false} {
		client, server := pair(t)
		config := spoofConfig(strict)
		conn, err := config.SpoofSNI(context.Background(), client, nil)
		common.Must(err)
		u := UClient(conn, config.GetTLSConfig(), &utls.HelloChrome_Auto).(*UConn)
		common.Must(u.BuildHandshakeState())
		for _, extension := range u.Extensions {
			if e, ok := extension.(*utls.KeyShareExtension); ok {
				e.KeyShares = slices.DeleteFunc(e.KeyShares, func(s utls.KeyShare) bool { return s.Group == utls.X25519 })
			}
		}
		names := make(chan string, 1)
		err = echo(t, u, u.HandshakeContext, tlsServer(server, names))
		if strict && (err == nil || !strings.Contains(err.Error(), "strict")) {
			t.Error("strict: should refuse: ", err)
		}
		if !strict && err != nil {
			t.Error("not strict: should go on without: ", err)
		}
	}
}

func TestSpoofNone(t *testing.T) {
	client, _ := pair(t)
	conn, err := (&Config{}).SpoofSNI(context.Background(), client, nil)
	common.Must(err)
	if conn != client || UClient(conn, &gotls.Config{}, &utls.HelloChrome_Auto).(*UConn).spoof != nil {
		t.Error("changes a config without sniSpoof")
	}
}

func TestSpoofWithECH(t *testing.T) {
	addr, configList := startSelfHostedECHServer(t, "public.example.net", realName)
	for _, name := range []string{"chrome", "firefox"} { // the others in uTLS have no ECH extension
		client, err := gonet.Dial("tcp", addr)
		common.Must(err)
		defer client.Close()
		config := spoofConfig(true)
		conn, err := config.SpoofSNI(context.Background(), client, nil)
		common.Must(err)
		tlsConfig := config.GetTLSConfig()
		tlsConfig.EncryptedClientHelloConfigList = configList
		u := UClient(conn, tlsConfig, PresetFingerprints[name]).(*UConn)
		u.SetDeadline(time.Now().Add(10 * time.Second))
		if err := u.HandshakeContext(context.Background()); err != nil {
			t.Error(name, ": ", err)
		} else if !u.ECHAccepted() {
			t.Error(name, ": ECH was not accepted")
		}
	}
}
