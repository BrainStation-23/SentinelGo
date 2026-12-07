package uploadproxy

import (
	"log"
	"sort"
	"strings"
	"sync"
	"time"

	"sentinelgo/internal/sanitize"
)

// Why an upload to an intercepted host couldn't be inspected (#527). They
// are reported in files.deep_inspection, so admins can tell "inspected and
// clean" from "never inspected".
const (
	// ReasonTLSUntrusted: the client got the proxy's certificate for the host
	// and then refused it or dropped the connection. A pinned app, or a
	// client that doesn't trust the device CA (its own trust store, an
	// enterprise policy that isn't applied).
	ReasonTLSUntrusted = "tls_untrusted"
	// ReasonWebSocket: a WebSocket upgrade. The proxy relays the stream but
	// doesn't read what is sent through it.
	ReasonWebSocket = "websocket"
	// ReasonTooLarge: a body over the files module's max_file_bytes. It is
	// decided by on_unscannable (and recorded as unscannable:too_large by
	// the file policies); counted here too so the coverage numbers are whole.
	ReasonTooLarge = "too_large"
)

// maxUninspectableHosts caps the per-host list in the status report. When it
// is full the entry seen longest ago makes room.
const maxUninspectableHosts = 20

// maxHostLen is the longest host name kept (a DNS name is at most 253).
const maxHostLen = 253

// reportEvery is how often one host and reason is reported as an event: the
// first time at once, then what came since at most once per period, as one
// event with a repeat_count. It matches the server's 5-minute folding window
// (Compliance-OS#1041), so a pinned client retrying all day is a row per
// window rather than one per connection.
const reportEvery = 5 * time.Minute

// Report is called with uploads to host that couldn't be inspected for
// reason, n of them since the last call for the same host and reason, and
// when the last of them happened. It runs on the proxy's goroutines and
// must not block.
type Report func(host, reason string, n uint64, at time.Time)

// UninspectableHost is one host and reason in the status report: how often
// it happened and when. It holds the host only, never a URL, a path or
// anything the client sent.
type UninspectableHost struct {
	Host    string    `json:"host"`
	Reason  string    `json:"reason"`
	Count   uint64    `json:"count"`
	FirstAt time.Time `json:"first_at"`
	LastAt  time.Time `json:"last_at"`

	reported   uint64    // Count when it was last reported
	reportedAt time.Time // when it was last reported; zero if never
}

// due reports whether e has uploads not yet reported and its period is over.
func (e *UninspectableHost) due(now time.Time) bool {
	return e.Count > e.reported && (e.reportedAt.IsZero() || now.Sub(e.reportedAt) >= reportEvery)
}

// pending is the report for e's unreported uploads, marking them reported.
func (e *UninspectableHost) pending(now time.Time) pendingReport {
	r := pendingReport{host: e.Host, reason: e.Reason, n: e.Count - e.reported, at: e.LastAt}
	e.reported, e.reportedAt = e.Count, now
	return r
}

type pendingReport struct {
	host, reason string
	n            uint64
	at           time.Time
}

type hostReason struct{ host, reason string }

// uninspectable counts uploads the proxy couldn't inspect, by reason and by
// host. Repeats of the same host and reason fold into one entry: a pinned
// client retries constantly, and only the first is logged. With a report
// function it also reports them, folded per reportEvery.
type uninspectable struct {
	mu      sync.Mutex
	now     func() time.Time
	report  Report      // nil: counted only
	enabled func() bool // nil: report whenever report is set
	counts  map[string]uint64
	hosts   map[hostReason]*UninspectableHost
	// evicted keeps when a host and reason dropped from hosts was last
	// reported, for one period: if it comes back within it, it waits for
	// the period like any other repeat instead of reporting again at once.
	evicted map[hostReason]time.Time
}

// maxEvicted caps the remembered evictions; the oldest goes first.
const maxEvicted = 256

func newUninspectable(now func() time.Time, report Report) *uninspectable {
	if now == nil {
		now = time.Now
	}
	return &uninspectable{now: now, report: report, counts: map[string]uint64{},
		hosts: map[hostReason]*UninspectableHost{}, evicted: map[hostReason]time.Time{}}
}

// when sets the function that says whether reports are wanted right now.
func (u *uninspectable) when(enabled func() bool) *uninspectable {
	u.enabled = enabled
	return u
}

// owe adds e's unreported uploads to out. While reporting is off they are
// dropped without starting a period, so the first upload after it comes on
// is reported at once rather than at the end of a period nothing was sent
// in.
func (u *uninspectable) owe(e *UninspectableHost, now time.Time, out []pendingReport) []pendingReport {
	if u.report == nil {
		return out
	}
	if u.enabled != nil && !u.enabled() {
		e.reported = e.Count
		return out
	}
	return append(out, e.pending(now))
}

// remember keeps an evicted entry's last report for one period.
func (u *uninspectable) remember(k hostReason, reportedAt, now time.Time) {
	for ek, at := range u.evicted {
		if now.Sub(at) >= reportEvery {
			delete(u.evicted, ek)
		}
	}
	if reportedAt.IsZero() || now.Sub(reportedAt) >= reportEvery {
		return
	}
	if len(u.evicted) >= maxEvicted {
		var oldest hostReason
		var at time.Time
		for ek, t := range u.evicted {
			if at.IsZero() || t.Before(at) {
				oldest, at = ek, t
			}
		}
		delete(u.evicted, oldest)
	}
	u.evicted[k] = reportedAt
}

// evictOldest drops the entry seen longest ago to make room. What it still
// owes is reported now rather than lost with it; its period goes on, so it
// can't report again early if it comes back.
func (u *uninspectable) evictOldest(now time.Time, out []pendingReport) []pendingReport {
	var oldest hostReason
	var at time.Time
	for hk, e := range u.hosts {
		if at.IsZero() || e.LastAt.Before(at) {
			oldest, at = hk, e.LastAt
		}
	}
	e := u.hosts[oldest]
	if e.Count > e.reported {
		out = u.owe(e, now, out)
	}
	u.remember(oldest, e.reportedAt, now)
	delete(u.hosts, oldest)
	return out
}

// add records one upload to host that couldn't be inspected for reason.
func (u *uninspectable) add(host, reason string) {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if len(host) > maxHostLen {
		host = host[:maxHostLen]
	}
	now := u.now().UTC()
	var out []pendingReport
	defer func() { u.send(out) }() // after the lock is released
	u.mu.Lock()
	defer u.mu.Unlock()
	u.counts[reason]++
	k := hostReason{host, reason}
	if e, ok := u.hosts[k]; ok {
		e.Count++
		e.LastAt = now
		if e.due(now) {
			out = u.owe(e, now, out)
		}
		return
	}
	if len(u.hosts) >= maxUninspectableHosts {
		out = u.evictOldest(now, out)
	}
	e := &UninspectableHost{Host: host, Reason: reason, Count: 1, FirstAt: now, LastAt: now}
	if at, ok := u.evicted[k]; ok {
		delete(u.evicted, k)
		if now.Sub(at) < reportEvery {
			e.reportedAt = at // reported within the period: wait for its end
		}
	}
	u.hosts[k] = e
	if e.due(now) {
		out = u.owe(e, now, out)
	}
	log.Printf("DLP: an upload to %s couldn't be inspected (%s)", sanitize.ForLog(host), reason) // #nosec G706 -- the client-supplied host has its line breaks removed (sanitize.ForLog)
}

// flush reports what came since the last report for every host and reason
// whose period is over. The service calls it on its watchdog tick, so the
// last retries of a burst are reported without waiting for another one.
func (u *uninspectable) flush() {
	if u.report == nil {
		return
	}
	now := u.now().UTC()
	var out []pendingReport
	u.mu.Lock()
	for _, e := range u.hosts {
		if e.due(now) {
			out = u.owe(e, now, out)
		}
	}
	u.mu.Unlock()
	u.send(out)
}

func (u *uninspectable) send(out []pendingReport) {
	for _, r := range out {
		u.report(r.host, r.reason, r.n, r.at)
	}
}

// snapshot returns the counts by reason and the hosts, most recent first;
// nil for both when nothing was recorded.
func (u *uninspectable) snapshot() (map[string]uint64, []UninspectableHost) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.counts) == 0 {
		return nil, nil
	}
	counts := make(map[string]uint64, len(u.counts))
	for r, n := range u.counts {
		counts[r] = n
	}
	hosts := make([]UninspectableHost, 0, len(u.hosts))
	for _, e := range u.hosts {
		hosts = append(hosts, *e)
	}
	sort.Slice(hosts, func(i, j int) bool {
		if !hosts[i].LastAt.Equal(hosts[j].LastAt) {
			return hosts[i].LastAt.After(hosts[j].LastAt)
		}
		if hosts[i].Host != hosts[j].Host {
			return hosts[i].Host < hosts[j].Host
		}
		return hosts[i].Reason < hosts[j].Reason
	})
	return counts, hosts
}
