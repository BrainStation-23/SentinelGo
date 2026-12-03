package tray

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestStateClean(t *testing.T) {
	s := State{Count: -3, Tooltip: "a\nb\tc"}.clean()
	if s.Count != 0 || s.Tooltip != "a b c" {
		t.Errorf("clean = %+v", s)
	}
	s = State{Count: 5000, Tooltip: strings.Repeat("é", MaxTooltip)}.clean()
	if s.Count != 999 || len(s.Tooltip) > MaxTooltip || !strings.HasPrefix(strings.Repeat("é", MaxTooltip), s.Tooltip) {
		t.Errorf("clean = %d, %d bytes", s.Count, len(s.Tooltip))
	}
}

// Run hands the badge each state from the pipe, skips lines that aren't
// one, reports clicks no closer than clickGap, and ends with the pipe.
func TestRun(t *testing.T) {
	old := runUI
	t.Cleanup(func() { runUI = old })
	var got []State
	runUI = func(states <-chan State, open func()) error {
		for s := range states {
			got = append(got, s)
			open()
			open() // a double click asks once
		}
		return nil
	}
	in := strings.NewReader("{\"count\":2,\"tooltip\":\"x\"}\nnot json\n" + strings.Repeat("x", maxStateLine+1) + "\n")
	var out bytes.Buffer
	if err := Run(in, &out); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != (State{Count: 2, Tooltip: "x"}) {
		t.Errorf("states = %+v", got)
	}
	if out.String() != "open\n" {
		t.Errorf("out = %q, want one open", out.String())
	}
}

// When the badge is slower than the pipe, only the newest state waits.
func TestReadStatesKeepsNewest(t *testing.T) {
	states := make(chan State, 1)
	readStates(strings.NewReader("{\"count\":1}\n{\"count\":2}\n{\"count\":3}\n"), states)
	var got []int
	for s := range states {
		got = append(got, s.Count)
	}
	if len(got) != 1 || got[0] != 3 {
		t.Errorf("states = %v, want [3]", got)
	}
}

func TestRunEndsWithThePipe(t *testing.T) {
	old := runUI
	t.Cleanup(func() { runUI = old })
	runUI = func(states <-chan State, _ func()) error {
		for range states {
		}
		return nil
	}
	r, w := io.Pipe()
	done := make(chan error, 1)
	go func() { done <- Run(r, io.Discard) }()
	_, _ = w.Write([]byte("{\"count\":1}\n"))
	_ = w.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestBadgeText(t *testing.T) {
	for n, want := range map[int]string{1: "1", 9: "9", 10: "9+", 120: "9+"} {
		if got := BadgeText(n); got != want {
			t.Errorf("BadgeText(%d) = %q, want %q", n, got, want)
		}
	}
}

// The icon is the logo at the asked size, with a red badge in the top-right
// corner when something waits, and nothing there otherwise.
func TestIcon(t *testing.T) {
	for _, size := range []int{16, 20, 24, 32, 48, 64} {
		plain := Icon(size, 0)
		if plain.Bounds().Dx() != size || plain.Bounds().Dy() != size {
			t.Fatalf("size %d: bounds %v", size, plain.Bounds())
		}
		badged := Icon(size, 3)
		reds := 0
		for y := 0; y < size/2; y++ {
			for x := size / 2; x < size; x++ {
				if badged.RGBAAt(x, y) == badgeRed {
					reds++
				}
				if plain.RGBAAt(x, y) == badgeRed {
					t.Fatalf("size %d: badge red without a count", size)
				}
			}
		}
		if reds < size*size/40 {
			t.Errorf("size %d: %d badge pixels in the top-right corner", size, reds)
		}
		// The logo's centre isn't covered.
		c := badged.RGBAAt(size/2, size*3/4)
		if c.A == 0 || c == badgeRed {
			t.Errorf("size %d: centre = %v", size, c)
		}
	}
}

func TestUnpremultiply(t *testing.T) {
	if r, g, b, a := unpremultiply(64, 32, 0, 128); r != 127 || g != 63 || b != 0 || a != 128 {
		t.Errorf("unpremultiply = %d %d %d %d", r, g, b, a)
	}
	if r, _, _, a := unpremultiply(10, 0, 0, 0); r != 10 || a != 0 {
		t.Error("transparent pixels change")
	}
}
