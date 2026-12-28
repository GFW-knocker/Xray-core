package rtp

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestStream(t *testing.T) {
	for _, c := range []struct {
		name        string
		secure      bool
		first, kind byte
		step        uint32
		header      int
		sizes       [2]int
	}{
		{"rtp", false, 0x80, 0, 160, 12, [2]int{172, 172}},
		{"srtp", true, 0x90, 111, 960, 20, [2]int{90, 150}},
	} {
		t.Run(c.name, func(t *testing.T) {
			sources := map[string]bool{}
			for range 50 {
				s := NewStream(c.secure)
				last := s.Next()
				sources[string(last[8:12])] = true
				for range 70000 / 50 {
					p := s.Next()
					if len(p) < c.sizes[0] || len(p) > c.sizes[1] {
						t.Fatal("size ", len(p))
					}
					if p[0] != c.first || p[1] != c.kind {
						t.Fatalf("header % x", p[:2])
					}
					if a, b := binary.BigEndian.Uint16(last[2:]), binary.BigEndian.Uint16(p[2:]); b != a+1 {
						t.Fatal("sequence ", a, " then ", b)
					}
					if a, b := binary.BigEndian.Uint32(last[4:]), binary.BigEndian.Uint32(p[4:]); b != a+c.step {
						t.Fatal("timestamp ", a, " then ", b)
					}
					if !bytes.Equal(p[8:12], last[8:12]) {
						t.Fatal("another source")
					}
					if bytes.Equal(p[c.header:c.header+40], last[c.header:c.header+40]) {
						t.Fatal("the same payload")
					}
					last = p
				}
				if c.secure && !bytes.Equal(last[12:16], []byte{0xBE, 0xDE, 0, 1}) {
					t.Fatalf("extension % x", last[12:20])
				}
			}
			if len(sources) != 50 {
				t.Error("sources: ", len(sources))
			}
		})
	}
}
