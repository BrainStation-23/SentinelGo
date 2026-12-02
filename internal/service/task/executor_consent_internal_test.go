package task

// Acceptance tests for #581 (contract v1 §5): provenance, local consent, the
// grace period and the exact bytes.

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"sentinelgo/internal/buildflavor"
	"sentinelgo/internal/buildflavor/flavortest"
	"sentinelgo/internal/consent"
	"sentinelgo/internal/taskstore"
)

// markerScript is a script for the host that writes marker when it runs.
func markerScript(marker string) (name, body string) {
	if runtime.GOOS == "windows" {
		return "task.cmd", "@echo ran> \"" + marker + "\"\r\n"
	}
	return "task.sh", "echo ran > '" + marker + "'\n"
}

const consentPayload = `{"profile": "all"}` // not what json.Marshal would write

// consentFixture is an executor enforcing local consent, with a fake clock,
// and a request task whose script writes a marker.
type consentFixture struct {
	s      *TaskExecutorService
	client *resultClient
	dbPath string
	marker string
	task   taskstore.Task
	now    time.Time
}

func newConsentFixture(t *testing.T) *consentFixture {
	t.Helper()
	isolateTempDir(t)
	f := &consentFixture{client: &resultClient{fakeTaskClient: &fakeTaskClient{}}}
	f.s, f.dbPath = newExecutorFixture(t, &fakeTaskClient{}, "http://127.0.0.1:0")
	f.s.pollingSvc.client = f.client
	f.s.consent.enforced = func() bool { return true }
	f.now = time.Date(2026, 12, 1, 14, 2, 0, 0, time.UTC)
	f.s.consent.now = func() time.Time { return f.now }

	f.marker = filepath.Join(t.TempDir(), "ran")
	name, body := markerScript(f.marker)
	payload := consentPayload
	f.task = taskstore.Task{
		ID: "t1", Slug: "clear-teams-cache", CommandKind: taskstore.CommandKindNormal,
		Payload:       map[string]interface{}{"profile": "server-copy"},
		Scripts:       map[string]interface{}{runtime.GOOS: map[string]interface{}{"filename": name, "body": body}},
		RequestID:     "r1",
		Provenance:    consent.ProvenanceRequest,
		ScriptSHA256:  consent.SHA256Hex([]byte(body)),
		PayloadJSON:   &payload,
		PayloadSHA256: consent.SHA256Hex([]byte(payload)),
	}
	return f
}

// allow records the owner's click at the fixture's current time.
func (f *consentFixture) allow(t *testing.T, graceMinutes int) {
	t.Helper()
	if err := f.s.consent.store.Put(consent.Entry{
		RequestID: f.task.RequestID, ScriptSHA256: f.task.ScriptSHA256, PayloadSHA256: f.task.PayloadSHA256,
		Decision: consent.DecisionAllow, DecidedAt: f.now, OSUser: "karim", GraceMinutes: graceMinutes, Reported: true,
	}); err != nil {
		t.Fatal(err)
	}
}

func (f *consentFixture) run(t *testing.T) {
	t.Helper()
	seedTasks(t, f.s.pollingSvc, f.task)
	f.s.ExecutePendingTasks(context.Background())
}

func (f *consentFixture) ran() bool {
	_, err := os.Stat(f.marker)
	return err == nil
}

// assertRefused checks the task failed with code and its script never ran.
func (f *consentFixture) assertRefused(t *testing.T, code string) {
	t.Helper()
	if f.ran() {
		t.Fatal("the script ran")
	}
	res := f.client.recordedResults()
	if len(res) != 1 || res[0]["error_code"] != code {
		t.Fatalf("results = %v, want one with error_code %s", res, code)
	}
	if row := readTaskRow(t, f.dbPath, f.task.ID); row.status != "failed" {
		t.Errorf("status = %s, want failed", row.status)
	}
}

func TestConsent_NoLocalConsent_Refused(t *testing.T) {
	flavortest.Require(t, buildflavor.Scripts, "script execution")
	f := newConsentFixture(t)
	f.run(t)
	f.assertRefused(t, consent.ErrorCodeMissing)
}

func TestConsent_DenyIsNoConsent(t *testing.T) {
	flavortest.Require(t, buildflavor.Scripts, "script execution")
	f := newConsentFixture(t)
	if err := f.s.consent.store.Put(consent.Entry{RequestID: "r1", ScriptSHA256: f.task.ScriptSHA256,
		PayloadSHA256: f.task.PayloadSHA256, Decision: consent.DecisionDeny, DecidedAt: f.now.Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	f.run(t)
	f.assertRefused(t, consent.ErrorCodeMissing)
}

func TestConsent_HashDiffersFromConsent_Refused(t *testing.T) {
	flavortest.Require(t, buildflavor.Scripts, "script execution")
	for name, edit := range map[string]func(*taskstore.Task){
		"script": func(tk *taskstore.Task) { tk.ScriptSHA256 = strings.Repeat("0", 64) },
		"payload": func(tk *taskstore.Task) {
			p := `{"profile": "none"}`
			tk.PayloadJSON, tk.PayloadSHA256 = &p, consent.SHA256Hex([]byte(p))
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newConsentFixture(t)
			f.allow(t, 30)
			f.now = f.now.Add(time.Hour)
			edit(&f.task)
			f.run(t)
			f.assertRefused(t, consent.ErrorCodeMismatch)
			if _, ok, _ := f.s.consent.store.Get("r1"); ok {
				t.Error("the consent entry survived a mismatch")
			}
		})
	}
}

// The task's hashes match the consent but the bytes received don't: refused
// before anything is written. With the temp dir missing, reaching the write
// would have failed with "create temp dir" instead.
func TestConsent_BytesDifferFromHash_NeverWritten(t *testing.T) {
	flavortest.Require(t, buildflavor.Scripts, "script execution")
	f := newConsentFixture(t)
	f.allow(t, 30)
	f.now = f.now.Add(time.Hour)
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	for _, k := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(k, missing)
	}
	name, _ := markerScript(f.marker)
	f.task.Scripts = map[string]interface{}{runtime.GOOS: map[string]interface{}{"filename": name, "body": "echo swapped"}}
	f.run(t)
	f.assertRefused(t, consent.ErrorCodeMismatch)
	if u := f.client.recorded(); len(u) != 1 || strings.Contains(u[0].note, "temp dir") {
		t.Errorf("updates = %+v, want a refusal before the temp dir", u)
	}
}

func TestConsent_HeldForGrace_ThenRuns(t *testing.T) {
	flavortest.Require(t, buildflavor.Scripts, "script execution")
	f := newConsentFixture(t)
	f.allow(t, 30)
	f.now = f.now.Add(29 * time.Minute)
	f.run(t)
	if f.ran() || len(f.client.recorded()) != 0 {
		t.Fatalf("held task ran or was reported: ran=%v updates=%+v", f.ran(), f.client.recorded())
	}
	if row := readTaskRow(t, f.dbPath, f.task.ID); row.status != "assigned" {
		t.Fatalf("held task status = %s, want assigned so it survives a restart", row.status)
	}

	f.now = f.now.Add(time.Minute)
	f.s.ExecutePendingTasks(context.Background())
	if !f.ran() {
		t.Fatalf("the task didn't run after the grace period: %+v", f.client.recorded())
	}
	if u := f.client.recorded(); len(u) != 1 || u[0].status != "success" {
		t.Errorf("updates = %+v, want one success", u)
	}
	if _, ok, _ := f.s.consent.store.Get("r1"); ok {
		t.Error("the consent wasn't used up")
	}
}

func TestConsent_TamperedGraceStillWaits30(t *testing.T) {
	flavortest.Require(t, buildflavor.Scripts, "script execution")
	f := newConsentFixture(t)
	f.allow(t, 1)
	f.now = f.now.Add(10 * time.Minute)
	f.run(t)
	if f.ran() {
		t.Fatal("a grace of 1 minute let the task run after 10")
	}
}

// The frozen payload_json is written byte for byte, and replaces the payload
// map the server also sent.
func TestConsent_PayloadJSONWrittenVerbatim(t *testing.T) {
	f := newConsentFixture(t)
	if v, err := f.s.gateTask(&f.task); v != gateHold && v != gateRefuse {
		t.Fatalf("gate without consent = %v, %v", v, err)
	}
	if f.task.Payload["profile"] != "all" {
		t.Errorf("payload = %v, want the frozen payload", f.task.Payload)
	}
	path := filepath.Join(t.TempDir(), "payload.json")
	if err := writePayload(path, f.task, nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); string(got) != consentPayload {
		t.Errorf("payload.json = %q, want %q exactly", got, consentPayload)
	}
}

// Custodian mode, or an OS without the dialog: the server's approval is
// trusted, as for an old agent (§1).
func TestConsent_NotEnforced_RunsWithoutLocalEntry(t *testing.T) {
	flavortest.Require(t, buildflavor.Scripts, "script execution")
	f := newConsentFixture(t)
	f.s.consent.enforced = func() bool { return false }
	f.run(t)
	if !f.ran() {
		t.Fatalf("not enforced: the task didn't run: %+v", f.client.recorded())
	}
}

// A task without a valid provenance is refused whatever it is, before
// anything runs, native handlers included.
func TestConsent_InvalidProvenance_Refused(t *testing.T) {
	for _, p := range []string{"", "manual"} {
		t.Run("provenance="+p, func(t *testing.T) {
			client := &resultClient{fakeTaskClient: &fakeTaskClient{}}
			s, dbPath := newExecutorFixture(t, &fakeTaskClient{}, "")
			s.pollingSvc.client = client
			called := false
			s.nativeHandlers["test-native"] = func(context.Context, taskstore.Task) (string, error) {
				called = true
				return "", nil
			}
			tk := taskstore.Task{ID: "t1", Slug: "test-native", Provenance: p}
			seedTasks(t, s.pollingSvc, tk)
			s.ExecutePendingTasks(context.Background())
			if called {
				t.Fatal("the handler ran")
			}
			u := client.recorded()
			if len(u) != 1 || u[0].status != "failed" || !strings.Contains(u[0].note, "provenance") {
				t.Errorf("updates = %+v, want a provenance refusal", u)
			}
			if row := readTaskRow(t, dbPath, "t1"); row.status != "failed" {
				t.Errorf("status = %s", row.status)
			}
		})
	}
}

// A non-request task's script is still checked against its script_sha256.
func TestConsent_PolicyScriptHashChecked(t *testing.T) {
	flavortest.Require(t, buildflavor.Scripts, "script execution")
	f := newConsentFixture(t)
	f.task.Provenance = consent.ProvenancePolicy
	f.task.ScriptSHA256 = strings.Repeat("1", 64)
	f.run(t)
	if f.ran() {
		t.Fatal("a script that doesn't match script_sha256 ran")
	}
	if u := f.client.recorded(); len(u) != 1 || u[0].status != "failed" {
		t.Errorf("updates = %+v", u)
	}
}

// The §5 fixture parses into tasks that pass the gate's own checks.
func TestConsent_GetTasksFixture(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "consent-v1", "get-tasks.json"))
	if err != nil {
		t.Fatal(err)
	}
	var resp taskstore.AgentTasksResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Tasks) != 2 {
		t.Fatalf("tasks = %d", len(resp.Tasks))
	}
	req, hk := resp.Tasks[0], resp.Tasks[1]
	if req.Provenance != "request" || req.RequestID == "" || req.NotBefore == nil || req.PayloadJSON == nil {
		t.Fatalf("request task = %+v", req)
	}
	if hk.Provenance != "housekeeping" || hk.RequestID != "" || hk.PayloadJSON != nil || hk.NotBefore != nil || hk.ScriptSHA256 != "" {
		t.Fatalf("housekeeping task = %+v", hk)
	}
	if err := applyFrozenPayload(&req, true); err != nil {
		t.Errorf("frozen payload: %v", err)
	}
	body := req.Scripts["windows"].(map[string]interface{})["body"].(string)
	if err := verifyScript(req, []byte(body)); err != nil {
		t.Errorf("script: %v", err)
	}
	if err := verifyScript(req, []byte(body+"\n")); err == nil || !errors.As(err, new(*consentError)) {
		t.Errorf("verifyScript on other bytes = %v, want a consent_mismatch", err)
	}
}
