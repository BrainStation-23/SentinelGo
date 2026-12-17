package security

import (
	"log"
	"slices"
	"sync"
	"time"
)

// check is one named part of a platform's collectSecurity (#680). run sets
// its result in a variable of collectSecurity; no two checks of one
// runChecks call may write the same variable.
type check struct {
	name string
	run  func()
}

// CheckTiming is how long one security check took (#680), for -debug-dump.
type CheckTiming struct {
	Name     string `json:"name"`
	Millis   int64  `json:"ms"`
	Panicked bool   `json:"panicked,omitempty"`
}

// runChecks runs the checks at the same time and waits for all of them. It
// returns their timings in the order given and keeps them for LastTimings.
//
// Most checks start a PowerShell or other process and wait on it, so running
// them together costs about as long as the slowest one instead of their sum.
//
// Each check has its own recover: a panic in a goroutine is not caught by
// the caller's recover (osinfo's per-collector one), it would end the agent.
// A check that panics leaves its result at the zero value.
func runChecks(checks ...check) []CheckTiming {
	timings := make([]CheckTiming, len(checks))
	var wg sync.WaitGroup
	for i, c := range checks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			timings[i] = runCheck(c)
		}()
	}
	wg.Wait()
	setLastTimings(timings)
	return timings
}

func runCheck(c check) (t CheckTiming) {
	t.Name = c.name
	start := time.Now()
	defer func() {
		t.Millis = time.Since(start).Milliseconds()
		if r := recover(); r != nil {
			t.Panicked = true
			log.Printf("security: check %s panicked (recovered, its fields stay empty): %v", c.name, r)
		}
	}()
	c.run()
	return t
}

var (
	timingsMu   sync.Mutex
	lastTimings []CheckTiming
)

func setLastTimings(t []CheckTiming) {
	timingsMu.Lock()
	defer timingsMu.Unlock()
	lastTimings = t
}

// LastTimings returns each security check's time on the latest collection,
// in the order the checks are listed (for -debug-dump). Nil before the
// first collection, and on platforms that don't time their checks yet.
func LastTimings() []CheckTiming {
	timingsMu.Lock()
	defer timingsMu.Unlock()
	return slices.Clone(lastTimings)
}
