package task

import (
	"context"
	"errors"
	"testing"
)

// The consent runner's hook runs after a successful poll only (#581).
func TestPollTasks_AfterPoll(t *testing.T) {
	client := &fakeTaskClient{}
	svc, _ := newPollingFixture(t, client)
	tm := NewTaskManagerWithPollingService(svc.cfg, svc)
	calls := 0
	tm.SetAfterPoll(func(context.Context) { calls++ })

	tm.pollTasks(context.Background())
	if calls != 1 {
		t.Fatalf("after a poll: %d calls, want 1", calls)
	}
	client.getErr = errors.New("server down")
	tm.pollTasks(context.Background())
	if calls != 1 {
		t.Errorf("after a failed poll: %d calls, want still 1", calls)
	}
}
