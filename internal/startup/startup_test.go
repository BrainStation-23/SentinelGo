package startup

import (
	"testing"
	"time"
)

func TestUploaded_ClosesInventoryAcceptedOnAgentInfoOnly(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	Begin()

	ch := InventoryAccepted()
	Uploaded(KindSoftware, false)
	Uploaded(KindServices, true)
	select {
	case <-ch:
		t.Fatal("software and services uploads must not close InventoryAccepted")
	default:
	}

	Uploaded(KindAgentInfo, false)
	select {
	case <-ch:
	default:
		t.Fatal("agent-info upload should close InventoryAccepted")
	}
	// A second agent-info upload must not close the channel again (panic).
	Uploaded(KindAgentInfo, false)
}

func TestUploaded_LogsOncePerKind(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	Begin()
	Uploaded(KindSoftware, false)
	if !logged[KindSoftware] {
		t.Fatal("first software upload should be recorded")
	}
	Uploaded(KindSoftware, false) // no second log line; must not panic
	if len(logged) != 1 {
		t.Fatalf("logged = %v, want only software", logged)
	}
}

func TestBegin_FirstCallWins(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	if Since() != 0 {
		t.Fatal("Since before Begin should be 0")
	}
	Begin()
	first := began
	time.Sleep(2 * time.Millisecond)
	Begin()
	if !began.Equal(first) {
		t.Fatal("a second Begin must not move the start time")
	}
	if Since() <= 0 {
		t.Fatal("Since after Begin should be positive")
	}
}
