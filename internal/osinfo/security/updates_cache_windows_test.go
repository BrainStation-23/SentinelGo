package security

import (
	"sync"
	"testing"
	"time"

	"sentinelgo/internal/osinfo/shared"
)

// fakeUpdatesSearch replaces the Windows Update search and clears the cache
// for the test. It returns the number of searches run.
func fakeUpdatesSearch(t *testing.T, results ...missingUpdatesResult) func() int {
	t.Helper()
	var mu sync.Mutex
	calls := 0
	orig := searchMissingUpdatesFn
	searchMissingUpdatesFn = func() missingUpdatesResult {
		mu.Lock()
		defer mu.Unlock()
		r := results[min(calls, len(results)-1)]
		calls++
		return r
	}
	resetUpdatesCache := func() {
		updatesMu.Lock()
		updatesCached, updatesAt = missingUpdatesResult{}, time.Time{}
		updatesMu.Unlock()
	}
	resetUpdatesCache()
	t.Cleanup(func() {
		searchMissingUpdatesFn = orig
		resetUpdatesCache()
	})
	return func() int {
		mu.Lock()
		defer mu.Unlock()
		return calls
	}
}

func okUpdates(ids ...string) missingUpdatesResult {
	r := missingUpdatesResult{ok: true}
	for _, id := range ids {
		r.updates = append(r.updates, shared.MissingUpdate{ID: id})
	}
	return r
}

func TestCachedMissingUpdates_ReusesSuccess(t *testing.T) {
	calls := fakeUpdatesSearch(t, okUpdates("KB1"), okUpdates("KB2"))
	first := cachedMissingUpdates()
	second := cachedMissingUpdates()
	if calls() != 1 {
		t.Fatalf("searched %d times, want 1", calls())
	}
	if !second.ok || len(second.updates) != 1 || second.updates[0].ID != "KB1" {
		t.Fatalf("second = %+v, want the cached KB1", second)
	}
	first.updates[0].ID = "changed"
	if cachedMissingUpdates().updates[0].ID != "KB1" {
		t.Error("a caller's change reached the cache")
	}
}

func TestCachedMissingUpdates_SearchesAgainAfterTTL(t *testing.T) {
	calls := fakeUpdatesSearch(t, okUpdates("KB1"), okUpdates("KB2"))
	cachedMissingUpdates()
	updatesMu.Lock()
	updatesAt = time.Now().Add(-missingUpdatesTTL)
	updatesMu.Unlock()
	if got := cachedMissingUpdates(); calls() != 2 || got.updates[0].ID != "KB2" {
		t.Fatalf("after the TTL: searched %d times, got %+v; want 2 and KB2", calls(), got)
	}
}

func TestCachedMissingUpdates_FailureNotKept(t *testing.T) {
	calls := fakeUpdatesSearch(t, missingUpdatesResult{}, okUpdates("KB1"))
	if got := cachedMissingUpdates(); got.ok {
		t.Fatalf("failed search returned ok: %+v", got)
	}
	if got := cachedMissingUpdates(); !got.ok || calls() != 2 {
		t.Fatalf("after a failure: searched %d times, got %+v; want a new search", calls(), got)
	}
}

func TestCachedMissingUpdates_OneSearchForConcurrentCallers(t *testing.T) {
	calls := fakeUpdatesSearch(t, okUpdates("KB1"))
	var wg sync.WaitGroup
	for range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !cachedMissingUpdates().ok {
				t.Error("concurrent caller got a failed result")
			}
		}()
	}
	wg.Wait()
	if calls() != 1 {
		t.Fatalf("searched %d times for concurrent callers, want 1", calls())
	}
}

// collectSecurity runs every check once, at the same time, without a panic
// (#680). The Windows Update search is faked: it can take half a minute.
// Under -race this is also the test that runs the real checks together.
func TestCollectSecurity_RunsEveryCheck(t *testing.T) {
	fakeUpdatesSearch(t, okUpdates("KB1"))
	info := collectSecurity()
	timings := LastTimings()
	if len(timings) < 16 {
		t.Fatalf("ran %d checks, want at least 16: %+v", len(timings), timings)
	}
	seen := map[string]bool{}
	for _, tm := range timings {
		if tm.Panicked {
			t.Errorf("check %s panicked", tm.Name)
		}
		if seen[tm.Name] {
			t.Errorf("check %s listed twice", tm.Name)
		}
		seen[tm.Name] = true
	}
	if info.Patching == nil || info.Patching.MissingUpdates == nil || len(*info.Patching.MissingUpdates) != 1 {
		t.Errorf("Patching = %+v, want the faked missing update", info.Patching)
	}
	if info.PostureSummary.OverallScore == "" {
		t.Error("posture summary left empty")
	}
}
