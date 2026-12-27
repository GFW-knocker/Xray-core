package wireguard

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/GFW-knocker/wireguard/device"
	"github.com/GFW-knocker/wireguard/tun/tuntest"
	"github.com/pion/stun/v3"
)

// TestSTUNNoise checks what the library sends ahead of a handshake.
func TestSTUNNoise(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	dev := device.NewDevice(tuntest.NewChannelTUN().TUN(), &bind{
		ctx: context.Background(),
		listenFunc: func(context.Context) (net.PacketConn, error) {
			return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		},
		reserved:         []byte{1, 2, 3}, // not for the noise
		Wnoise:           "stun",
		WnoisecountFrom:  2,
		WnoisecountTo:    2,
		WpayloadsizeFrom: 50,
		WpayloadsizeTo:   50,
	}, device.NewLogger(device.LogLevelSilent, ""))
	defer dev.Close()
	if err := dev.IpcSet(`private_key=0000000000000000000000000000000000000000000000000000000000000001
public_key=0000000000000000000000000000000000000000000000000000000000000002
endpoint=` + server.LocalAddr().String() + `
persistent_keepalive_interval=1
`); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}

	server.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 2000)
	var last []byte
	count := 0
	for {
		n, _, err := server.ReadFrom(buf)
		if err != nil {
			t.Fatal(err)
		}
		if n == device.MessageInitiationSize && !stun.IsMessage(buf[:n]) {
			break
		}
		if err := stun.Decode(buf[:n], stun.New()); err != nil {
			t.Fatalf("%x: %v", buf[:n], err)
		}
		if count%2 == 1 && !bytes.Equal(buf[:n], last) {
			t.Error("a burst has different requests")
		}
		last = append(last[:0], buf[:n]...)
		count++
	}
	if count == 0 || count%2 != 0 {
		t.Error("requests ahead of the handshake: ", count)
	}
}
