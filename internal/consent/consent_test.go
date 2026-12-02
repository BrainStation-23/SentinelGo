package consent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"sentinelgo/internal/constants"
	"sentinelgo/internal/supabase"
)

// fixtureDir holds the shared contract v1 fixtures (Compliance-OS
// scripts/fixtures/agent-consent-v1, §6). Both sides test the same bytes.
const fixtureDir = "../service/task/testdata/consent-v1"

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(fixtureDir, name)) // #nosec G304 -- test fixture
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestProvenance(t *testing.T) {
	for _, p := range []string{"request", "policy", "remediation", "housekeeping"} {
		if !ValidProvenance(p) {
			t.Errorf("ValidProvenance(%q) = false", p)
		}
	}
	for _, p := range []string{"", "Request", "manual", "null"} {
		if ValidProvenance(p) {
			t.Errorf("ValidProvenance(%q) = true, want a refusal", p)
		}
	}
}

func TestGrace_FloorIsCompiledIn(t *testing.T) {
	for _, tc := range []struct {
		minutes int
		want    time.Duration
	}{{0, 30 * time.Minute}, {5, 30 * time.Minute}, {-60, 30 * time.Minute}, {30, 30 * time.Minute}, {45, 45 * time.Minute}} {
		if got := Grace(tc.minutes); got != tc.want {
			t.Errorf("Grace(%d) = %v, want %v", tc.minutes, got, tc.want)
		}
	}
}

func TestPayloadHashFixture(t *testing.T) {
	var pair struct {
		PayloadJSON   string `json:"payload_json"`
		PayloadSHA256 string `json:"payload_sha256"`
		ScriptBody    string `json:"script_body"`
		ScriptSHA256  string `json:"script_sha256"`
	}
	if err := json.Unmarshal(readFixture(t, "payload-sha256.json"), &pair); err != nil {
		t.Fatal(err)
	}
	if got := SHA256Hex([]byte(pair.PayloadJSON)); got != pair.PayloadSHA256 {
		t.Errorf("payload hash = %s, want %s", got, pair.PayloadSHA256)
	}
	if got := SHA256Hex([]byte(pair.ScriptBody)); got != pair.ScriptSHA256 {
		t.Errorf("script hash = %s, want %s", got, pair.ScriptSHA256)
	}
}

// ── mode ─────────────────────────────────────────────────────────────────────

func TestMode_DefaultAndPinned(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	path := ModePath(cfgPath)
	if got := LoadMode(path); got != ModeOwner {
		t.Fatalf("no file: mode = %s, want owner", got)
	}
	if err := SaveMode(path, ModeCustodian); err != nil {
		t.Fatal(err)
	}
	if got := LoadMode(path); got != ModeCustodian {
		t.Errorf("mode = %s, want custodian", got)
	}
	if err := SaveMode(path, Mode("lenient")); err == nil {
		t.Error("SaveMode accepted an unknown mode")
	}
}

func TestMode_DamagedFileIsOwner(t *testing.T) {
	path := filepath.Join(t.TempDir(), ModeFileName)
	if err := os.WriteFile(path, []byte("custodain\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := LoadMode(path); got != ModeOwner {
		t.Errorf("mode = %s, want owner for a damaged file", got)
	}
}

// The server can't set custodian mode: nothing the agent receives (here, a
// config.json written from server settings) is read for the mode.
func TestMode_ServerCantSetCustodian(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"consent_mode":"custodian","config":{"consent_mode":"custodian"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := LoadMode(ModePath(cfgPath)); got != ModeOwner {
		t.Errorf("mode = %s, want owner: only the pinned file sets it", got)
	}
	if !Enforced(ModeOwner) && PromptSupported() {
		t.Error("owner mode with a dialog must enforce local consent")
	}
	if Enforced(ModeCustodian) {
		t.Error("custodian mode must not require a local click")
	}
}

// ── store ────────────────────────────────────────────────────────────────────

func TestStore_PutGetDelete(t *testing.T) {
	s := NewStore(filepath.Join(t.TempDir(), StoreFileName))
	if _, ok, err := s.Get("r1"); err != nil || ok {
		t.Fatalf("empty store Get = %v, %v", ok, err)
	}
	e := Entry{RequestID: "r1", PayloadSHA256: "bb", Decision: DecisionAllow, DecidedAt: time.Now().UTC().Truncate(time.Second)}
	if err := s.Put(e); err != nil {
		t.Fatal(err)
	}
	got, ok, err := s.Get("r1")
	if err != nil || !ok || got.PayloadSHA256 != "bb" || !got.DecidedAt.Equal(e.DecidedAt) {
		t.Fatalf("Get = %+v, %v, %v", got, ok, err)
	}
	if err := s.Delete("r1"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.Get("r1"); ok {
		t.Error("entry still there after Delete")
	}
	if err := s.Put(Entry{}); err == nil {
		t.Error("Put accepted an entry without a request id")
	}
}

func TestStore_DamagedIsAnError(t *testing.T) {
	path := filepath.Join(t.TempDir(), StoreFileName)
	if err := os.WriteFile(path, []byte(`{"version":1,"entries":`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := NewStore(path).Get("r1"); err == nil {
		t.Error("a damaged store must be an error, never an empty store that could be overwritten silently")
	}
}

func TestStore_Reconcile(t *testing.T) {
	s := NewStore(filepath.Join(t.TempDir(), StoreFileName))
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	for _, e := range []Entry{
		{RequestID: "listed", Decision: DecisionAllow, DecidedAt: now},
		{RequestID: "gone-unreported", Decision: DecisionAllow, DecidedAt: now},
		{RequestID: "gone-reported", Decision: DecisionAllow, DecidedAt: now, Reported: true},
		{RequestID: "old", Decision: DecisionAllow, DecidedAt: now.Add(-8 * 24 * time.Hour), Reported: true},
	} {
		if err := s.Put(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Reconcile([]string{"listed"}, now); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]bool{"listed": true, "gone-unreported": false, "gone-reported": true, "old": false} {
		if _, ok, _ := s.Get(id); ok != want {
			t.Errorf("%s kept = %v, want %v", id, ok, want)
		}
	}
}

// ── check ────────────────────────────────────────────────────────────────────

func TestCheck(t *testing.T) {
	decided := time.Date(2026, 12, 1, 14, 2, 0, 0, time.UTC)
	allow := Entry{RequestID: "r1", ScriptSHA256: "aa", PayloadSHA256: "bb", Decision: DecisionAllow, DecidedAt: decided, GraceMinutes: 30}
	task := TaskFacts{RequestID: "r1", ScriptSHA256: "AA", PayloadSHA256: "bb", HasScript: true}
	deny := allow
	deny.Decision = DecisionDeny
	tampered := allow
	tampered.GraceMinutes = 1 // a database edit can't shorten the wait
	cases := []struct {
		name  string
		entry *Entry
		task  TaskFacts
		now   time.Time
		want  Verdict
	}{
		{"no entry", nil, task, decided.Add(time.Hour), Missing},
		{"deny", &deny, task, decided.Add(time.Hour), Missing},
		{"other request", &allow, TaskFacts{RequestID: "r2", ScriptSHA256: "aa", PayloadSHA256: "bb", HasScript: true}, decided.Add(time.Hour), Missing},
		{"script differs", &allow, TaskFacts{RequestID: "r1", ScriptSHA256: "cc", PayloadSHA256: "bb", HasScript: true}, decided.Add(time.Hour), Mismatch},
		{"payload differs", &allow, TaskFacts{RequestID: "r1", ScriptSHA256: "aa", PayloadSHA256: "cc", HasScript: true}, decided.Add(time.Hour), Mismatch},
		{"no script hash", &allow, TaskFacts{RequestID: "r1", PayloadSHA256: "bb", HasScript: true}, decided.Add(time.Hour), Mismatch},
		{"no payload hash", &allow, TaskFacts{RequestID: "r1", ScriptSHA256: "aa", HasScript: true}, decided.Add(time.Hour), Mismatch},
		{"inside grace", &allow, task, decided.Add(29 * time.Minute), Hold},
		{"tampered grace still 30", &tampered, task, decided.Add(10 * time.Minute), Hold},
		{"grace over", &allow, task, decided.Add(30 * time.Minute), Run},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := Check(tc.entry, tc.task, tc.now)
			if got != tc.want {
				t.Errorf("Check = %s, want %s", got, tc.want)
			}
		})
	}
	native := Entry{RequestID: "n1", PayloadSHA256: "bb", Decision: DecisionAllow, DecidedAt: decided}
	if got, _ := Check(&native, TaskFacts{RequestID: "n1", PayloadSHA256: "bb"}, decided.Add(time.Hour)); got != Run {
		t.Errorf("native request = %s, want run (no script hash for a native command)", got)
	}
}

// ── requests ─────────────────────────────────────────────────────────────────

type fakeRPC struct {
	fn     string
	params map[string]any
	answer string
	err    error
}

func (f *fakeRPC) RPC(_ context.Context, fn string, params, out any, _ ...supabase.CallOption) error {
	f.fn = fn
	f.params, _ = params.(map[string]any)
	if f.err != nil {
		return f.err
	}
	return json.Unmarshal([]byte(f.answer), out)
}

func TestFetchRequests_Fixture(t *testing.T) {
	f := &fakeRPC{answer: string(readFixture(t, "get-consent-requests.json"))}
	got, err := FetchRequests(context.Background(), f, nil)
	if err != nil {
		t.Fatal(err)
	}
	if f.fn != GetRequestsRPC || got.GraceMinutes != 30 || len(got.Requests) != 1 {
		t.Fatalf("FetchRequests = %+v via %s", got, f.fn)
	}
	q := got.Requests[0]
	if q.Phase != PhaseApprove || q.Command.Name != "Clear Teams cache" || q.RequestedBy.Name != "Rahim Uddin" {
		t.Errorf("request = %+v", q)
	}
	if ids := got.IDs(); len(ids) != 1 || ids[0] != q.RequestID {
		t.Errorf("IDs = %v", ids)
	}
}

func TestRequestVerify_Fixture(t *testing.T) {
	var got Requests
	if err := json.Unmarshal(readFixture(t, "get-consent-requests.json"), &got); err != nil {
		t.Fatal(err)
	}
	q := got.Requests[0]
	entry, ok := q.Script("windows")
	if !ok || entry.Filename != "clear-teams.ps1" {
		t.Fatalf("Script(windows) = %+v, %v", entry, ok)
	}
	if _, ok := q.Script("linux"); ok {
		t.Error("the fixture has only a windows slot")
	}
	h, err := q.Verify([]byte(entry.Body))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if h.Script != *q.ScriptSHA256 || h.Payload != *q.PayloadSHA256 {
		t.Errorf("hashes = %+v", h)
	}
	if _, err := q.Verify([]byte(entry.Body + " ")); err == nil {
		t.Error("Verify accepted a script that differs from script_sha256")
	}
	if _, err := q.Verify(nil); err == nil {
		t.Error("Verify accepted a missing script for a request with script_sha256")
	}
	bad := q
	tampered := `{"profile": "none"}`
	bad.PayloadJSON = &tampered
	if _, err := bad.Verify([]byte(entry.Body)); err == nil {
		t.Error("Verify accepted payload_json that differs from payload_sha256")
	}
}

func TestOwnerMatches(t *testing.T) {
	users := []string{"karim", `CORP\karim`}
	for _, u := range []string{"karim", "KARIM", `CORP\karim`, `corp\Karim`} {
		if !OwnerMatches(users, u) {
			t.Errorf("OwnerMatches(%q) = false", u)
		}
	}
	if !OwnerMatches([]string{`CORP\karim`}, "karim") {
		t.Error("a bare session user matches DOMAIN\\user")
	}
	if !OwnerMatches([]string{"karim"}, `CORP\karim`) {
		t.Error("DOMAIN\\user matches a bare os_users entry")
	}
	if OwnerMatches([]string{`CORP\karim`}, `OTHER\karim`) {
		t.Error("different domains must not match")
	}
	for _, u := range []string{"", "rahim", "karim2"} {
		if OwnerMatches(users, u) {
			t.Errorf("OwnerMatches(%q) = true", u)
		}
	}
}

func TestReport(t *testing.T) {
	f := &fakeRPC{answer: `{"status":"approved","not_before":"2026-12-01T14:32:10Z"}`}
	e := Entry{RequestID: "r1", ScriptSHA256: "aa", PayloadSHA256: "bb", Decision: DecisionAllow, OSUser: "karim"}
	got, err := Report(context.Background(), f, nil, e)
	if err != nil || got.Status != "approved" {
		t.Fatalf("Report = %+v, %v", got, err)
	}
	if f.fn != ReportRPC || f.params["p_request_id"] != "r1" || f.params["p_decision"] != "allow" ||
		f.params["p_script_sha256"] != "aa" || f.params["p_payload_sha256"] != "bb" || f.params["p_os_user"] != "karim" {
		t.Errorf("params = %v", f.params)
	}
	e.ScriptSHA256 = ""
	if _, err := Report(context.Background(), f, nil, e); err != nil || f.params["p_script_sha256"] != nil {
		t.Errorf("native request: p_script_sha256 = %v, want null", f.params["p_script_sha256"])
	}
}

func TestReport_Errors(t *testing.T) {
	cases := []struct {
		code, msg string
		want      error
	}{
		{"42501", "", ErrNotForThisAgent},
		{"P0002", "", ErrUnknownRequest},
		{"22023", "hash_mismatch", ErrHashMismatch},
		{"22023", "not_pending", ErrNotPending},
		{"22023", "expired", ErrExpired},
		{"22023", "not_owner", ErrNotOwner},
	}
	for _, tc := range cases {
		f := &fakeRPC{err: &supabase.APIError{Status: 400, Code: tc.code, Message: tc.msg}}
		_, err := Report(context.Background(), f, nil, Entry{RequestID: "r1", Decision: DecisionDeny})
		if !errors.Is(err, tc.want) || !Final(err) {
			t.Errorf("%s %s: err = %v, want %v (final)", tc.code, tc.msg, err, tc.want)
		}
	}
	f := &fakeRPC{err: errors.New("network down")}
	if _, err := Report(context.Background(), f, nil, Entry{RequestID: "r1"}); err == nil || Final(err) {
		t.Errorf("network error = %v, want a retryable error", err)
	}
}

// The capability and enforcement go together (§1): an agent that advertises
// command_consent_v1 must enforce local consent in owner mode, and one that
// enforces must advertise it, or requests stall or skip the device.
func TestPromptSupportedMatchesCapability(t *testing.T) {
	advertised := slices.Contains(constants.Capabilities(), constants.CapabilityCommandConsent)
	if advertised != PromptSupported() {
		t.Errorf("command_consent_v1 advertised = %v, PromptSupported = %v", advertised, PromptSupported())
	}
	if PromptSupported() != Enforced(ModeOwner) {
		t.Errorf("owner mode enforced = %v, want %v", Enforced(ModeOwner), PromptSupported())
	}
}

// An installer can pin the mode before the agent first ran: the config
// folder is created.
func TestSaveMode_CreatesFolder(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "not-yet", ".sentinelgo", "config.json")
	if err := SaveMode(ModePath(cfgPath), ModeCustodian); err != nil {
		t.Fatal(err)
	}
	if got := LoadMode(ModePath(cfgPath)); got != ModeCustodian {
		t.Errorf("mode = %s, want custodian", got)
	}
}

func TestSaveMode_FolderCantBeCreated(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// The config folder would have to be inside a regular file.
	if err := SaveMode(ModePath(filepath.Join(blocker, ".sentinelgo", "config.json")), ModeCustodian); err == nil {
		t.Error("SaveMode succeeded where the folder can't exist")
	}
}
