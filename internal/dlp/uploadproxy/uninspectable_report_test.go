package uploadproxy

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"sentinelgo/internal/dlp/events"
)

type reported struct {
	host, reason string
	n            uint64
	at           time.Time
}

type reportLog struct {
	mu  sync.Mutex
	got []reported
}

func (l *reportLog) report(host, reason string, n uint64, at time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.got = append(l.got, reported{host, reason, n, at})
}

func (l *reportLog) take() []reported {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := l.got
	l.got = nil
	return out
}

// The first upload of a host and reason is reported at once; the ones after
// it fold into one report per reportEvery, sent by the next upload or flush
// once the period is over.
func TestUninspectable_ReportFolds(t *testing.T) {
	t0 := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	now := t0
	var l reportLog
	u := newUninspectable(func() time.Time { return now }, l.report)

	u.add("Upload.Example.com", ReasonTLSUntrusted)
	if got := l.take(); len(got) != 1 || got[0] != (reported{"upload.example.com", ReasonTLSUntrusted, 1, t0}) {
		t.Fatalf("first: %+v", got)
	}
	for i := 0; i < 3; i++ {
		now = now.Add(time.Minute)
		u.add("upload.example.com", ReasonTLSUntrusted)
	}
	u.flush()
	if got := l.take(); len(got) != 0 {
		t.Fatalf("reported within the period: %+v", got)
	}
	last := now
	now = t0.Add(reportEvery)
	u.flush()
	if got := l.take(); len(got) != 1 || got[0].n != 3 || !got[0].at.Equal(last) {
		t.Fatalf("after the period: %+v", got)
	}
	u.flush()
	if got := l.take(); len(got) != 0 {
		t.Fatalf("nothing new, reported again: %+v", got)
	}

	// A burst after a quiet period: the first is reported by the upload.
	now = now.Add(reportEvery)
	u.add("upload.example.com", ReasonTLSUntrusted)
	if got := l.take(); len(got) != 1 || got[0].n != 1 {
		t.Fatalf("after a quiet period: %+v", got)
	}
	// Another reason for the same host is its own report.
	u.add("upload.example.com", ReasonWebSocket)
	if got := l.take(); len(got) != 1 || got[0].reason != ReasonWebSocket {
		t.Fatalf("websocket: %+v", got)
	}
	// Reporting leaves the status counts alone.
	if counts, _ := u.snapshot(); counts[ReasonTLSUntrusted] != 5 || counts[ReasonWebSocket] != 1 {
		t.Errorf("counts %v", counts)
	}
}

// A host dropped from the full list reports what it still owed.
func TestUninspectable_ReportOnEviction(t *testing.T) {
	t0 := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	now := t0
	var l reportLog
	u := newUninspectable(func() time.Time { return now }, l.report)
	u.add("old.example.com", ReasonWebSocket)
	u.add("old.example.com", ReasonWebSocket) // owed: 1
	for i := 0; i < maxUninspectableHosts-1; i++ {
		now = now.Add(time.Second)
		u.add(fmt.Sprintf("h%02d.example.com", i), ReasonWebSocket)
	}
	l.take()
	now = now.Add(time.Second)
	u.add("new.example.com", ReasonWebSocket)
	got := l.take()
	if len(got) != 2 || got[0] != (reported{"old.example.com", ReasonWebSocket, 1, t0}) || got[1].host != "new.example.com" {
		t.Fatalf("eviction: %+v", got)
	}
}

// Without a report function nothing is reported, and flush does nothing.
func TestUninspectable_NoReport(t *testing.T) {
	u := newUninspectable(nil, nil)
	u.add("a.example.com", ReasonWebSocket)
	u.flush()
	if counts, _ := u.snapshot(); counts[ReasonWebSocket] != 1 {
		t.Errorf("counts %v", counts)
	}
}

// The event carries the host and reason only: no file, policy, findings or
// process, in the shape the server accepts (Compliance-OS#1041).
func TestUninspectableEvent(t *testing.T) {
	at := time.Date(2026, 12, 3, 9, 30, 0, 0, time.FixedZone("x", 3600))
	ev := UninspectableEvent("v7", "upload.example.com", ReasonTLSUntrusted, 12, at)
	if ev.EventID == "" || !ev.OccurredAt.Equal(at) || ev.OccurredAt.Location() != time.UTC {
		t.Errorf("id %q at %v", ev.EventID, ev.OccurredAt)
	}
	b, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]any{
		"channel": "file.upload", "action": "monitored", "severity": "low", "policy_id": "",
		"policy_version": "v7", "repeat_count": float64(12),
	} {
		if m[k] != want {
			t.Errorf("%s = %v, want %v", k, m[k], want)
		}
	}
	for _, k := range []string{"file", "process", "correlation", "override", "would_have", "network_block", "excerpt"} {
		if _, ok := m[k]; ok {
			t.Errorf("%s is set: %s", k, b)
		}
	}
	if f, ok := m["findings"].([]any); !ok || len(f) != 0 {
		t.Errorf("findings = %v, want []", m["findings"])
	}
	if d, _ := m["destination"].(map[string]any); d["type"] != "upload" || d["host"] != "upload.example.com" || len(d) != 2 {
		t.Errorf("destination = %v", d)
	}
	if s, _ := m["scan"].(map[string]any); s["status"] != "uninspectable:tls_untrusted" || s["verdict_source"] != "" {
		t.Errorf("scan = %v", s)
	}

	if huge := UninspectableEvent("v", "h", ReasonWebSocket, 1<<40, at); huge.RepeatCount != 1<<31-1 {
		t.Errorf("repeat_count %d not bounded", huge.RepeatCount)
	}
}

// The service sends events only while the bundle asks for them, never for
// too_large (the file policies record that one), under the bundle's version.
func TestService_UninspectableEvents(t *testing.T) {
	s, _ := newTestService(t, &fakeRedirector{}, &fakeTruster{})
	sink := s.opts.Sink.(*recordingSink)
	plain := inspectionBundle(`"drive.example.com"`)
	withEvents := strings.Replace(plain, `"bypass"`, `"uninspectable_events": true, "bypass"`, 1)

	s.Apply(context.Background(), compileBundle(t, plain))
	s.proxy.uninsp.add("a.example.com", ReasonTLSUntrusted)
	if evs := uninspectableEvents(sink); len(evs) != 0 {
		t.Fatalf("events without the flag: %+v", evs)
	}

	c := compileBundle(t, withEvents)
	s.Apply(context.Background(), c)
	s.proxy.uninsp.add("b.example.com", ReasonTLSUntrusted)
	s.proxy.uninsp.add("c.example.com", ReasonTooLarge)
	s.proxy.uninsp.add("d.example.com", ReasonWebSocket)
	eventually(t, "the events", func() bool { return len(uninspectableEvents(sink)) >= 2 })
	evs := uninspectableEvents(sink)
	if len(evs) != 2 || evs[0].Destination.Host != "b.example.com" || evs[0].Scan.Status != "uninspectable:tls_untrusted" ||
		evs[1].Scan.Status != "uninspectable:websocket" || evs[0].PolicyVersion != c.Version {
		t.Fatalf("events: %+v", evs)
	}

	s.Apply(context.Background(), compileBundle(t, plain))
	s.proxy.uninsp.add("e.example.com", ReasonWebSocket)
	if evs := uninspectableEvents(sink); len(evs) != 2 {
		t.Errorf("events after the flag went off: %d", len(evs))
	}
}

func uninspectableEvents(s *recordingSink) []events.Event {
	var out []events.Event
	for _, ev := range s.events() {
		if ev.Scan != nil && strings.HasPrefix(ev.Scan.Status, ScanStatusUninspectable) {
			out = append(out, ev)
		}
	}
	return out
}

// A host evicted from the full list and back within its period waits for
// the period's end, like any repeat: one event per host and reason per
// period, eviction or not.
func TestUninspectable_EvictedKeepsPeriod(t *testing.T) {
	t0 := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	now := t0
	var l reportLog
	u := newUninspectable(func() time.Time { return now }, l.report)
	u.add("old.example.com", ReasonWebSocket)
	for i := 0; i < maxUninspectableHosts; i++ { // the last one evicts old
		now = now.Add(time.Second)
		u.add(fmt.Sprintf("h%02d.example.com", i), ReasonWebSocket)
	}
	l.take()
	now = now.Add(time.Second)
	u.add("old.example.com", ReasonWebSocket) // back, within its period
	if got := l.take(); containsHost(got, "old.example.com") {
		t.Fatalf("back within the period, reported at once: %+v", got)
	}
	now = t0.Add(reportEvery)
	u.flush()
	got := l.take()
	if !containsHost(got, "old.example.com") {
		t.Fatalf("after the period: %+v; want old.example.com reported", got)
	}
}

func containsHost(rs []reported, host string) bool {
	for _, r := range rs {
		if r.host == host {
			return true
		}
	}
	return false
}

// While reporting is off nothing is reported and no period starts: the
// first upload after it comes on is reported at once, without the ones
// from before.
func TestUninspectable_ReportingOff(t *testing.T) {
	now := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	var l reportLog
	on := false
	u := newUninspectable(func() time.Time { return now }, l.report).when(func() bool { return on })
	u.add("a.example.com", ReasonWebSocket)
	u.add("a.example.com", ReasonWebSocket)
	u.flush()
	if got := l.take(); len(got) != 0 {
		t.Fatalf("reported while off: %+v", got)
	}
	on = true
	now = now.Add(time.Minute)
	u.add("a.example.com", ReasonWebSocket)
	if got := l.take(); len(got) != 1 || got[0].n != 1 {
		t.Fatalf("first after turning on: %+v; want one report of 1", got)
	}
}

type blockingSink struct{ release chan struct{} }

func (b blockingSink) Emit(events.Event) { <-b.release }

// A stuck event queue doesn't hold up the proxy: reports are handed off,
// and dropped once the hand-off is full.
func TestService_ReportDoesNotBlock(t *testing.T) {
	s, _ := newTestService(t, &fakeRedirector{}, &fakeTruster{})
	sink := blockingSink{release: make(chan struct{})}
	s.opts.Sink = sink
	withEvents := strings.Replace(inspectionBundle(`"drive.example.com"`), `"bypass"`, `"uninspectable_events": true, "bypass"`, 1)
	s.Apply(context.Background(), compileBundle(t, withEvents))
	defer close(sink.release) // before Stop, which waits for the emitter
	done := make(chan struct{})
	go func() {
		for i := 0; i < 2*reportQueue; i++ {
			s.reportUninspectable(fmt.Sprintf("h%d.example.com", i), ReasonWebSocket, 1, time.Now())
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("reporting blocked on the sink")
	}
}
