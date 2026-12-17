//go:build linux || darwin

package security

import (
	"slices"
	"sync"
	"testing"
	"time"
)

// rendezvous makes the commands in keys wait for each other (#682): each
// call of the returned func with one of them blocks until every one of them
// has been called, and fails the test after 5 s. Checks run one after
// another would never all be waiting at once. Other keys pass straight
// through.
func rendezvous(t *testing.T, keys ...string) func(key string) {
	t.Helper()
	var (
		mu   sync.Mutex
		seen = map[string]bool{}
		all  = make(chan struct{})
	)
	return func(key string) {
		if !slices.Contains(keys, key) {
			return
		}
		mu.Lock()
		if !seen[key] {
			seen[key] = true
			if len(seen) == len(keys) {
				close(all)
			}
		}
		mu.Unlock()
		select {
		case <-all:
		case <-time.After(5 * time.Second):
			t.Errorf("%q waited alone: the security checks ran one after another", key)
		}
	}
}

// assertCheckTimings fails unless the latest collection timed exactly the
// checks in want, in that order, and none of them panicked.
func assertCheckTimings(t *testing.T, want []string) {
	t.Helper()
	timings := LastTimings()
	got := make([]string, len(timings))
	for i, tm := range timings {
		got[i] = tm.Name
		if tm.Panicked {
			t.Errorf("check %s panicked", tm.Name)
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("timed checks = %q, want %q", got, want)
	}
}
