package sip

import (
	"bufio"
	"bytes"
	"net/textproto"
	"regexp"
	"strings"
	"testing"
)

func TestOptionsRequest(t *testing.T) {
	line := regexp.MustCompile(`^OPTIONS sip:\d+@10(\.\d{1,3}){3} SIP/2\.0$`)
	seen := map[string]bool{}
	for range 500 {
		raw := OptionsRequest()
		if len(raw) > 500 || !bytes.HasSuffix(raw, []byte("\r\n\r\n")) {
			t.Fatalf("%d bytes: %q", len(raw), raw)
		}
		r := textproto.NewReader(bufio.NewReader(bytes.NewReader(raw)))
		first, err := r.ReadLine()
		if err != nil || !line.MatchString(first) {
			t.Fatalf("%q %v", first, err)
		}
		h, err := r.ReadMIMEHeader()
		if err != nil {
			t.Fatal(err)
		}
		// all that RFC 3261 8.1.1 requires
		for _, name := range []string{"Via", "Max-Forwards", "From", "To", "Call-Id", "Cseq"} {
			if len(h[name]) != 1 || h[name][0] == "" {
				t.Fatalf("%s: %q", name, h[name])
			}
		}
		if h.Get("Content-Length") != "0" || !strings.HasSuffix(h.Get("Cseq"), " OPTIONS") || !strings.Contains(h.Get("Via"), ";branch=z9hG4bK") {
			t.Fatalf("%q", raw)
		}
		for _, id := range []string{h.Get("Call-Id"), h.Get("Via")} {
			if seen[id] {
				t.Fatal("repeated: ", id)
			}
			seen[id] = true
		}
	}
}
