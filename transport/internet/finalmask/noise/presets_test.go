package noise

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"net"
	"sync/atomic"
	"testing"

	"github.com/pion/stun/v3"
)

func TestQuicInitPacket(t *testing.T) {
	// All three of size, first byte and version are what make the prime work,
	// so all three are asserted along with the header layout around them.
	p := quicInitPacket()
	if p == nil {
		t.Fatal("quicInitPacket returned nil")
	}
	if len(p) != quicInitSize {
		t.Fatalf("length = %d, want %d", len(p), quicInitSize)
	}
	if p[0]&0xF0 != 0xC0 {
		t.Errorf("first byte = %#x, want 0xc0-0xcf (long header, Initial)", p[0])
	}
	if got := hex.EncodeToString(p[1:5]); got != "6b3343cf" {
		t.Errorf("version = %s, want 6b3343cf (QUIC v2)", got)
	}
	if p[5] != 8 {
		t.Errorf("DCID length = %#x, want 0x08", p[5])
	}
	if p[14] != 8 {
		t.Errorf("SCID length = %#x, want 0x08", p[14])
	}
	if p[23] != 0x00 {
		t.Errorf("token length = %#x, want 0x00", p[23])
	}
	if got := hex.EncodeToString(p[24:26]); got != "4400" {
		t.Errorf("length varint = %s, want 4400", got)
	}
}

func TestQuicHeaderVersions(t *testing.T) {
	// "quic" must emit QUIC v2 (RFC 9369) and "quicv1" the old v1 (RFC 9000).
	for _, tc := range []struct {
		gen     string
		version string
	}{
		{GenQUIC, "6b3343cf"},
		{GenQUICv1, "00000001"},
	} {
		t.Run(tc.gen, func(t *testing.T) {
			p := generate(tc.gen)
			if len(p) != 18 {
				t.Fatalf("length = %d, want 18", len(p))
			}
			if got := hex.EncodeToString(p[1:5]); got != tc.version {
				t.Errorf("version = %s, want %s", got, tc.version)
			}
			if p[5] != 0x08 {
				t.Errorf("DCID length = %#x, want 0x08", p[5])
			}
			if got := hex.EncodeToString(p[14:18]); got != "000044d0" {
				t.Errorf("trailer = %s, want 000044d0", got)
			}
		})
	}
}

func TestQuicHeaderFirstByteSpread(t *testing.T) {
	// The first byte is a random pick from clist: every index must be
	// reachable, and nothing outside the list may appear.
	clist := map[byte]bool{0xDC: true, 0xDE: true, 0xD3: true, 0xD9: true, 0xD0: true, 0xEC: true, 0xEE: true, 0xE3: true}
	seen := map[byte]bool{}
	for i := 0; i < 400; i++ {
		p := generate(GenQUIC)
		if !clist[p[0]] {
			t.Fatalf("first byte %#x is not in clist", p[0])
		}
		seen[p[0]] = true
	}
	if len(seen) != len(clist) {
		t.Errorf("only %d of %d clist entries seen over 400 packets", len(seen), len(clist))
	}
}

func TestGeneratorsRerollPerCall(t *testing.T) {
	// The point of a generator over a literal packet is that nothing is
	// constant on the wire, so the connection IDs must differ every time.
	for _, tc := range []struct {
		gen  string
		dcid [2]int
	}{
		{GenQUIC, [2]int{6, 14}},
		{GenQUICInit, [2]int{6, 14}},
		{GenSTUN, [2]int{8, 20}}, // the transaction ID
	} {
		t.Run(tc.gen, func(t *testing.T) {
			seen := map[string]bool{}
			const n = 64
			for i := 0; i < n; i++ {
				p := generate(tc.gen)
				seen[hex.EncodeToString(p[tc.dcid[0]:tc.dcid[1]])] = true
			}
			if len(seen) != n {
				t.Errorf("%d distinct IDs over %d packets, want all distinct", len(seen), n)
			}
		})
	}
}

// One item is one packet, except for the streams: a run of them that belong together.
func TestSendNoiseRuns(t *testing.T) {
	for _, tc := range []struct {
		gen   string
		count int
		start string
	}{
		{GenSTUN, 1, "\x00\x01"},
		{GenSIP, 1, "OPTIONS sip:"},
		{GenRTP, 3, "\x80\x00"},
		{GenSRTP, 3, "\x90\x6f"},
	} {
		t.Run(tc.gen, func(t *testing.T) {
			raw := &fakePacketConn{}
			conn, err := NewConnClient(&Config{Items: []*Item{{Gen: tc.gen}}}, raw)
			if err != nil {
				t.Fatal(err)
			}
			for range 2 { // the noise goes before the first packet only
				if _, err := conn.WriteTo([]byte("data"), &net.UDPAddr{Port: 1}); err != nil {
					t.Fatal(err)
				}
			}
			sent := raw.packets()
			if len(sent) != tc.count+2 || string(sent[tc.count]) != "data" {
				t.Fatalf("packets: %x", sent)
			}
			for i, p := range sent[:tc.count] {
				if string(p[:len(tc.start)]) != tc.start {
					t.Errorf("packet %d: %x", i, p)
				}
				if tc.count > 1 && (string(p[8:12]) != string(sent[0][8:12]) || binary.BigEndian.Uint16(p[2:]) != binary.BigEndian.Uint16(sent[0][2:])+uint16(i)) {
					t.Errorf("packet %d is not the next of the stream: %x", i, p)
				}
			}
		})
	}
}

func TestSendNoiseCount(t *testing.T) {
	send := func(t *testing.T, items ...*Item) [][]byte {
		t.Helper()
		raw := &fakePacketConn{}
		conn, err := NewConnClient(&Config{Items: items}, raw)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.WriteTo([]byte("data"), &net.UDPAddr{Port: 1}); err != nil {
			t.Fatal(err)
		}
		sent := raw.packets()
		if string(sent[len(sent)-1]) != "data" {
			t.Fatalf("the last packet is %x", sent[len(sent)-1])
		}
		return sent[:len(sent)-1]
	}

	t.Run("repeats with new content", func(t *testing.T) {
		for _, item := range []*Item{
			{Gen: GenSTUN},
			{Gen: GenSIP},
			{Gen: GenQUICInit},
			{Gen: GenQUIC, RandMin: 5, RandMax: 5, RandRangeMax: 255},
			{RandMin: 30, RandMax: 30, RandRangeMax: 255},
			{Segments: []*Segment{{Kind: Segment_COUNTER}}},
		} {
			item.CountMin, item.CountMax = 4, 4
			seen := make(map[string]bool)
			sent := send(t, item)
			for _, p := range sent {
				seen[string(p)] = true
			}
			if len(sent) != 4 || len(seen) != 4 {
				t.Errorf("%v: %d packets, %d of them different, want 4", item, len(sent), len(seen))
			}
		}
	})

	t.Run("literal", func(t *testing.T) {
		sent := send(t, &Item{Packet: []byte("a"), CountMin: 3, CountMax: 3}, &Item{Packet: []byte("b")})
		if got := string(bytes.Join(sent, nil)); got != "aaab" {
			t.Errorf("sent %q, want aaab", got)
		}
	})

	t.Run("one stream", func(t *testing.T) {
		for _, gen := range []string{GenRTP, GenSRTP} {
			for count, want := range map[int64]int{0: 3, 1: 3, 2: 3, 3: 3, 5: 5, 50: 50} {
				sent := send(t, &Item{Gen: gen, CountMin: count, CountMax: count})
				if len(sent) != want {
					t.Errorf("%s count %d: %d packets, want %d", gen, count, len(sent), want)
				}
				for i, p := range sent {
					if string(p[8:12]) != string(sent[0][8:12]) || binary.BigEndian.Uint16(p[2:]) != binary.BigEndian.Uint16(sent[0][2:])+uint16(i) {
						t.Errorf("%s count %d: packet %d is not the next of the stream", gen, count, i)
					}
				}
			}
		}
	})

	t.Run("range", func(t *testing.T) {
		seen := make(map[int]bool)
		for range 200 {
			seen[len(send(t, &Item{Packet: []byte("a"), CountMin: 2, CountMax: 4}))] = true
		}
		if len(seen) != 3 || !seen[2] || !seen[3] || !seen[4] {
			t.Errorf("a count of 2-4 sent these numbers of packets: %v", seen)
		}
	})
}

func TestIsGenerator(t *testing.T) {
	for _, name := range []string{GenQUIC, GenQUICv1, GenQUICInit, GenSTUN, GenSIP, GenRTP, GenSRTP} {
		if !IsGenerator(name) {
			t.Errorf("IsGenerator(%q) = false, want true", name)
		}
		if stream := name == GenRTP || name == GenSRTP; stream && len(generateRun(name, 1)) == 0 || !stream && generate(name) == nil {
			t.Errorf("%q made no packet", name)
		}
	}
	for _, name := range []string{"", "none", "random", "QUIC", "quicinit2"} {
		if IsGenerator(name) {
			t.Errorf("IsGenerator(%q) = true, want false", name)
		}
		if generate(name) != nil {
			t.Errorf("generate(%q) returned a packet, want nil", name)
		}
	}
	for _, name := range []string{GenQUICInit, GenSTUN, GenSIP, GenRTP, GenSRTP} {
		if !IsFixedSize(name) {
			t.Errorf("IsFixedSize(%q) = false, want true", name)
		}
	}
	for _, name := range []string{GenQUIC, GenQUICv1, ""} {
		if IsFixedSize(name) {
			t.Errorf("IsFixedSize(%q) = true, want false", name)
		}
	}
}

func TestItemDatagram(t *testing.T) {
	// rand alone and packet alone must behave exactly as they did before
	// generators existed; gen and gen+rand are the new shapes.
	literal := []byte{0xd0, 0x6b, 0x33, 0x43, 0xcf}

	t.Run("rand only", func(t *testing.T) {
		buf, ok := (&Item{RandMin: 18, RandMax: 18, RandRangeMax: 255}).datagram(new(atomic.Uint32))
		if !ok || len(buf) != 18 {
			t.Fatalf("len = %d, ok = %v, want 18, true", len(buf), ok)
		}
	})

	t.Run("packet only", func(t *testing.T) {
		buf, ok := (&Item{Packet: literal}).datagram(new(atomic.Uint32))
		if !ok || hex.EncodeToString(buf) != "d06b3343cf" {
			t.Fatalf("buf = %x, ok = %v, want the literal verbatim", buf, ok)
		}
	})

	t.Run("empty item still sends", func(t *testing.T) {
		// Pre-generator behaviour: an item with neither shape wrote a
		// zero-length datagram rather than being skipped.
		buf, ok := (&Item{}).datagram(new(atomic.Uint32))
		if !ok || len(buf) != 0 {
			t.Fatalf("len = %d, ok = %v, want 0, true", len(buf), ok)
		}
	})

	t.Run("packet plus rand", func(t *testing.T) {
		buf, ok := (&Item{Packet: literal, RandMin: 5, RandMax: 5, RandRangeMax: 255}).datagram(new(atomic.Uint32))
		if !ok || len(buf) != 10 {
			t.Fatalf("len = %d, ok = %v, want 10, true", len(buf), ok)
		}
		if hex.EncodeToString(buf[:5]) != "d06b3343cf" {
			t.Errorf("head = %x, want the literal", buf[:5])
		}
	})

	t.Run("gen only", func(t *testing.T) {
		buf, ok := (&Item{Gen: GenQUICInit}).datagram(new(atomic.Uint32))
		if !ok || len(buf) != quicInitSize {
			t.Fatalf("len = %d, ok = %v, want %d, true", len(buf), ok, quicInitSize)
		}
	})

	t.Run("gen plus rand", func(t *testing.T) {
		// This is the wnoise "quic" shape: 18-byte header + wpayloadsize.
		buf, ok := (&Item{Gen: GenQUIC, RandMin: 5, RandMax: 5, RandRangeMax: 255}).datagram(new(atomic.Uint32))
		if !ok || len(buf) != 23 {
			t.Fatalf("len = %d, ok = %v, want 23, true", len(buf), ok)
		}
		if got := hex.EncodeToString(buf[1:5]); got != "6b3343cf" {
			t.Errorf("version = %s, want 6b3343cf", got)
		}
	})

	t.Run("stun", func(t *testing.T) {
		buf, ok := (&Item{Gen: GenSTUN}).datagram(new(atomic.Uint32))
		if !ok || !stun.IsMessage(buf) {
			t.Fatalf("ok = %v, want a STUN message, got %x", ok, buf)
		}
	})

	t.Run("unknown gen is skipped", func(t *testing.T) {
		// The config builder rejects this, so it should be unreachable; if it
		// ever is reached, send nothing rather than a bare payload.
		if _, ok := (&Item{Gen: "nope", RandMin: 5, RandMax: 5}).datagram(new(atomic.Uint32)); ok {
			t.Error("ok = true, want false")
		}
	})
}
