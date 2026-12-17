// Package startup records how long after start the agent's first inventory
// uploads went out (#673), and signals when the first hardware/OS inventory
// was accepted, which the startup update check waits for (#675).
package startup

import (
	"log"
	"sync"
	"time"
)

// Inventory kinds passed to Uploaded.
const (
	KindAgentInfo = "agent-info"
	KindSoftware  = "software"
	KindServices  = "services"
)

var (
	mu       sync.Mutex
	began    time.Time
	logged   map[string]bool
	accepted chan struct{}
	closed   bool
)

func init() { Reset() }

// Begin records the start time. Only the first call after Reset counts, so a
// restarted component doesn't move it.
func Begin() {
	mu.Lock()
	defer mu.Unlock()
	if began.IsZero() {
		began = time.Now()
	}
}

// Since is the time since Begin, or 0 before Begin.
func Since() time.Duration {
	mu.Lock()
	defer mu.Unlock()
	if began.IsZero() {
		return 0
	}
	return time.Since(began)
}

// Uploaded logs, once per kind, how long after start that kind's first upload
// finished. unchanged means the server already had the same data, so nothing
// was resent. An agent-info upload also closes InventoryAccepted.
func Uploaded(kind string, unchanged bool) {
	mu.Lock()
	defer mu.Unlock()
	if kind == KindAgentInfo && !closed {
		close(accepted)
		closed = true
	}
	if logged[kind] {
		return
	}
	logged[kind] = true
	if began.IsZero() {
		return
	}
	note := ""
	if unchanged {
		note = " (unchanged, not resent)"
	}
	log.Printf("Startup: first %s upload done %v after start%s", kind, time.Since(began).Round(time.Millisecond), note)
}

// InventoryAccepted is closed once the first hardware/OS inventory upload
// has been accepted by the server.
func InventoryAccepted() <-chan struct{} {
	mu.Lock()
	defer mu.Unlock()
	return accepted
}

// Reset clears all state. For tests.
func Reset() {
	mu.Lock()
	defer mu.Unlock()
	began = time.Time{}
	logged = make(map[string]bool)
	accepted = make(chan struct{})
	closed = false
}
