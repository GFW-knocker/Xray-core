//go:build !windows

package internet

import "testing"

func TestTCPResetLower(t *testing.T) {
	s := resetServerFor("test")
	if s != resetServerFor("test") {
		t.Fatal("not shared")
	}
	fail := func(times, want int) {
		t.Helper()
		for range times {
			s.done(false, s.current())
		}
		if got := s.current(); got != want {
			t.Error("lower by ", got, ", not ", want)
		}
	}
	fail(1, 0)
	s.done(true, 0)
	fail(1, 0)
	fail(1, 1)
	s.done(false, 0) // from before
	fail(1, 1)
	s.done(true, 1)
	fail(2, 2)
	fail(2, 0)
}
