package wireguard

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/GFW-knocker/Xray-core/common/protocol/rtp"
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

// TestStreamNoise checks that the packets of a stream follow each other on the wire, from
// one burst to the next too, and that a whole SIP request goes out as it is.
func TestStreamNoise(t *testing.T) {
	for _, c := range []struct {
		noise string
		start string
		run   int
	}{
		{"sip", "OPTIONS sip:", 1},
		{"rtp", "\x80\x00", 3},
		{"srtp", "\x90\x6f", 3},
	} {
		for _, limit := range []int{0, 9} { // without and with "wrotation"
			t.Run(fmt.Sprint(c.noise, " ", limit), func(t *testing.T) {
				server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal(err)
				}
				defer server.Close()
				listen := func() (net.PacketConn, error) {
					return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				}
				b := &bind{
					ctx: context.Background(),
					listenFunc: func(context.Context) (net.PacketConn, error) {
						if limit == 0 {
							return listen()
						}
						return newRotator(limit, listen, func() {})
					},
					Wnoise:           c.noise,
					WnoisecountFrom:  c.run,
					WnoisecountTo:    c.run,
					WpayloadsizeFrom: 50,
					WpayloadsizeTo:   50,
				}
				if c.run > 1 {
					b.noiseStream = rtp.NewStream(c.noise == "srtp")
				}
				dev := device.NewDevice(tuntest.NewChannelTUN().TUN(), b, device.NewLogger(device.LogLevelSilent, ""))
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
				var noise [][]byte
				for {
					n, _, err := server.ReadFrom(buf)
					if err != nil {
						t.Fatal(err)
					}
					if n == device.MessageInitiationSize && buf[0] == device.MessageInitiationType {
						break
					}
					noise = append(noise, bytes.Clone(buf[:n]))
				}
				if len(noise) == 0 || len(noise)%c.run != 0 {
					t.Fatal("packets ahead of the handshake: ", len(noise))
				}
				for i, p := range noise {
					if !bytes.HasPrefix(p, []byte(c.start)) {
						t.Errorf("packet %d: %x", i, p)
					}
					if c.run > 1 && binary.BigEndian.Uint16(p[2:]) != binary.BigEndian.Uint16(noise[0][2:])+uint16(i) {
						t.Errorf("packet %d does not follow: %x", i, p[:12])
					}
				}
			})
		}
	}
}
