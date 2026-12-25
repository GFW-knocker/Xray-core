package core_test

import (
	"fmt"
	"io"
	gonet "net"
	"testing"
	"time"

	"github.com/GFW-knocker/Xray-core/common"
	"github.com/GFW-knocker/Xray-core/common/net"
	"github.com/GFW-knocker/Xray-core/common/serial"
	"github.com/GFW-knocker/Xray-core/core"
	"github.com/GFW-knocker/Xray-core/transport/internet"
	httpheader "github.com/GFW-knocker/Xray-core/transport/internet/headers/http"
	"github.com/GFW-knocker/Xray-core/transport/internet/raw"
	"google.golang.org/protobuf/proto"
)

// What a panel built with an older core sends for a RAW inbound: the old
// transport name and the old name of the settings message.
func TestOldRAWSettings(t *testing.T) {
	want := &raw.Config{HeaderSettings: serial.ToTypedMessage(&httpheader.Config{}), AcceptProxyProtocol: true}
	value, err := proto.Marshal(want)
	common.Must(err)
	settings, err := internet.ToMemoryStreamConfig(&internet.StreamConfig{
		ProtocolName: "tcp",
		TransportSettings: []*internet.TransportConfig{{
			ProtocolName: "tcp",
			Settings:     &serial.TypedMessage{Type: "xray.transport.internet.tcp.Config", Value: value},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if settings.ProtocolName != "raw" || !proto.Equal(settings.ProtocolSettings.(*raw.Config), want) {
		t.Fatalf("got %s with %v", settings.ProtocolName, settings.ProtocolSettings)
	}
}

// startOutbound runs an instance whose only outbound is this one, tagged "out".
func startOutbound(t *testing.T, outbound string) *core.Instance {
	t.Helper()
	instance, err := core.StartInstance("json", []byte(`{"log": {"loglevel": "none"}, "outbounds": [{"tag": "out", `+outbound+`}]}`))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { instance.Close() })
	return instance
}

func listenTCP(t *testing.T) (gonet.Listener, net.Port) {
	t.Helper()
	l, err := gonet.Listen("tcp", "127.0.0.1:0")
	common.Must(err)
	t.Cleanup(func() { l.Close() })
	return l, net.Port(l.Addr().(*gonet.TCPAddr).Port)
}

// jvless is vless with another version byte, on every connection it opens:
// multiplex dials on its own and must not fall back to plain vless.
func TestJVLessVersionByte(t *testing.T) {
	for _, mux := range []string{"", `, "mux": {"enabled": true, "concurrency": 8}`} {
		server, port := listenTCP(t)
		instance := startOutbound(t, fmt.Sprintf(`"protocol": "jvless", "settings": {"address": "127.0.0.1", "port": %d, "id": "27848739-7e62-4138-9fd3-098a63964b6b", "encryption": "none"}%s`, port, mux))
		conn, err := core.Dial(t.Context(), instance, net.TCPDestination(net.LocalHostIP, 80))
		common.Must(err)
		common.Must2(conn.Write([]byte("hello")))

		common.Must(server.(*gonet.TCPListener).SetDeadline(time.Now().Add(5 * time.Second)))
		got, err := server.Accept()
		if err != nil {
			t.Fatal(err)
		}
		common.Must(got.SetReadDeadline(time.Now().Add(5 * time.Second)))
		var version [1]byte
		if _, err := io.ReadFull(got, version[:]); err != nil {
			t.Fatal(err)
		}
		if version[0] != 0x78 {
			t.Errorf("version byte %#x on the wire%s, want 0x78", version[0], mux)
		}
		got.Close()
		conn.Close()
	}
}

// Connections belong to their outbound: they end when it is removed.
func TestRemoveOutboundEndsConnections(t *testing.T) {
	server, port := listenTCP(t)
	go func() {
		for {
			conn, err := server.Accept()
			if err != nil {
				return
			}
			go io.Copy(conn, conn)
		}
	}()
	instance := startOutbound(t, `"protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}`)
	conn, err := core.Dial(t.Context(), instance, net.TCPDestination(net.LocalHostIP, port))
	common.Must(err)
	defer conn.Close()
	common.Must2(conn.Write([]byte("hi")))
	if _, err := io.ReadFull(conn, make([]byte, 2)); err != nil {
		t.Fatal(err)
	}

	common.Must(instance.Outbound.RemoveHandler(t.Context(), "out"))
	done := make(chan error, 1)
	go func() {
		_, err := conn.Read(make([]byte, 1))
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Error("read data from a removed outbound")
		}
	case <-time.After(5 * time.Second):
		t.Error("the connection outlived its outbound")
	}
}
