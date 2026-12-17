package security

import (
	"sync/atomic"
	"testing"
	"time"
)

func TestRunChecks_RunsAtTheSameTime(t *testing.T) {
	const n = 4
	var started atomic.Int32
	release := make(chan struct{})
	checks := make([]check, n)
	for i := range checks {
		checks[i] = check{name: "c", run: func() {
			if started.Add(1) == n {
				close(release)
			}
			select {
			case <-release:
			case <-time.After(5 * time.Second):
				t.Error("checks ran one after another")
			}
		}}
	}
	runChecks(checks...)
	if got := started.Load(); got != n {
		t.Fatalf("started %d checks, want %d", got, n)
	}
}

func TestRunChecks_TimingsInOrder(t *testing.T) {
	var a, b string
	timings := runChecks(
		check{"first", func() { time.Sleep(20 * time.Millisecond); a = "a" }},
		check{"second", func() { b = "b" }},
	)
	if a != "a" || b != "b" {
		t.Fatalf("results not set: a=%q b=%q", a, b)
	}
	if len(timings) != 2 || timings[0].Name != "first" || timings[1].Name != "second" {
		t.Fatalf("timings = %+v, want first then second", timings)
	}
	if timings[0].Millis < 20 {
		t.Errorf("first took %dms, want at least 20", timings[0].Millis)
	}
	last := LastTimings()
	if len(last) != 2 || last[0] != timings[0] || last[1] != timings[1] {
		t.Errorf("LastTimings() = %+v, want %+v", last, timings)
	}
	last[0].Name = "changed"
	if LastTimings()[0].Name != "first" {
		t.Error("LastTimings returned the stored slice, not a copy")
	}
}

func TestRunChecks_PanicIsRecovered(t *testing.T) {
	var after string
	timings := runChecks(
		check{"boom", func() { panic("check bug") }},
		check{"ok", func() { after = "set" }},
	)
	if !timings[0].Panicked || timings[1].Panicked {
		t.Fatalf("timings = %+v, want only boom marked panicked", timings)
	}
	if after != "set" {
		t.Error("a panic in one check stopped another")
	}
}

func TestRunChecks_None(t *testing.T) {
	if got := runChecks(); len(got) != 0 {
		t.Fatalf("runChecks() = %+v, want none", got)
	}
}
