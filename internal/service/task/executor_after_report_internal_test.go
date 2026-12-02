package task

import (
	"context"
	"errors"
	"testing"

	"sentinelgo/internal/config"
	"sentinelgo/internal/service/task/native"
	"sentinelgo/internal/taskstore"
)

// afterReportHandler records when AfterReport runs relative to the task's
// status updates (agent-uninstall, #578).
type afterReportHandler struct {
	err    error
	client *fakeTaskClient
	seen   []int // number of status updates when AfterReport ran
}

func (h *afterReportHandler) Slugs() []string { return []string{"test-after-report"} }
func (h *afterReportHandler) Run(context.Context, *config.Config, taskstore.Task) (string, error) {
	return "started", h.err
}
func (h *afterReportHandler) AfterReport(context.Context, *config.Config, taskstore.Task) {
	h.seen = append(h.seen, len(h.client.recorded()))
}

var testAfterReport = &afterReportHandler{}

func init() { native.Register(testAfterReport) }

func TestExecuteTask_AfterReportRunsOnlyAfterSuccessIsReported(t *testing.T) {
	for _, handlerErr := range []error{nil, errors.New("refused")} {
		client := &fakeTaskClient{}
		testAfterReport.err, testAfterReport.client, testAfterReport.seen = handlerErr, client, nil
		s, _ := newExecutorFixture(t, client, "")
		tk := taskstore.Task{Provenance: "policy", ID: "t1", Slug: "test-after-report"}
		seedTasks(t, s.pollingSvc, tk)

		s.executeTask(context.Background(), tk)

		ups := client.recorded()
		if len(ups) != 1 {
			t.Fatalf("handlerErr=%v: %d status updates", handlerErr, len(ups))
		}
		if handlerErr != nil {
			if len(testAfterReport.seen) != 0 {
				t.Error("AfterReport ran for a failed task")
			}
			continue
		}
		if ups[0].status != "success" || len(testAfterReport.seen) != 1 || testAfterReport.seen[0] != 1 {
			t.Errorf("updates %v, AfterReport saw %v updates (want after the success)", ups, testAfterReport.seen)
		}
	}
}
