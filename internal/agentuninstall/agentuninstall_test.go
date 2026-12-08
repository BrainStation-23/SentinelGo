package agentuninstall

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"sentinelgo/internal/supabase"
)

const testToken = "4K7QX-M2ZPA-91HVD-RT0EB-WJ6SN-C83FY"

func TestBuildPlan_Golden(t *testing.T) {
	cases := []struct {
		name   string
		method Method
		env    Env
		want   string
	}{
		{"msi generic, protected", MethodMSI, Env{
			GOOS: "windows", ProductCode: "{11111111-2222-3333-4444-555555555555}", HasToken: true,
			ExePath: `C:\Program Files\SentinelGo\sentinelgo.exe`, ConfigPath: `C:\SentinelGo\.sentinelgo\config.json`,
			SystemRoot: `C:\Windows`, ProgramData: `C:\ProgramData`,
		}, `exec C:\Windows\System32\msiexec.exe /x {11111111-2222-3333-4444-555555555555} /qn UNINSTALL_TOKEN=<uninstall-token> /l*v C:\ProgramData\SentinelGo\uninstall.log (critical)
cleanup
remove-all C:\Program Files\SentinelGo
remove-all C:\SentinelGo
`},
		{"msi per-agent, protection off", MethodMSI, Env{
			GOOS: "windows", ProductCode: "{11111111-2222-3333-4444-555555555555}",
			ExePath: `C:\SentinelGo\sentinelgo.exe`, ConfigPath: `C:\SentinelGo\.sentinelgo\config.json`,
		}, `exec C:\Windows\System32\msiexec.exe /x {11111111-2222-3333-4444-555555555555} /qn /l*v C:\ProgramData\SentinelGo\uninstall.log (critical)
cleanup
remove-all C:\SentinelGo
`},
		{"install.bat", MethodWindowsService, Env{
			GOOS: "windows", ExePath: `C:\SentinelGo\sentinelgo.exe`, ConfigPath: `C:\SentinelGo\.sentinelgo\config.json`,
		}, `stop-service SentinelGo (critical)
delete-service SentinelGo (critical)
cleanup
remove-all C:\SentinelGo
`},
		{"macOS pkg", MethodMacOSPkg, Env{
			GOOS: "darwin", ExePath: "/opt/sentinelgo/sentinelgo", ConfigPath: "/opt/sentinelgo/.sentinelgo/config.json",
		}, `exec /bin/launchctl bootout system /Library/LaunchDaemons/com.sentinelgo.agent.plist
remove /Library/LaunchDaemons/com.sentinelgo.agent.plist
remove /var/log/sentinelgo.log
exec /usr/sbin/pkgutil --forget com.sentinelgo.agent
cleanup
remove-all /opt/sentinelgo
`},
		{"macOS install.sh", MethodLaunchd, Env{
			GOOS: "darwin", ExePath: "/opt/sentinelgo/sentinelgo", ConfigPath: "/opt/sentinelgo/.sentinelgo/config.json",
		}, `exec /bin/launchctl bootout system /Library/LaunchDaemons/com.sentinelgo.agent.plist
remove /Library/LaunchDaemons/com.sentinelgo.agent.plist
remove /var/log/sentinelgo.log
cleanup
remove-all /opt/sentinelgo
`},
		{"linux", MethodSystemd, Env{
			GOOS: "linux", ExePath: "/opt/sentinelgo/sentinelgo", ConfigPath: "/opt/sentinelgo/.sentinelgo/config.json",
		}, `exec systemctl stop sentinelgo
exec systemctl disable sentinelgo
remove /etc/systemd/system/sentinelgo.service
exec systemctl daemon-reload
cleanup
remove-all /opt/sentinelgo
`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			steps, err := BuildPlan(c.method, c.env)
			if err != nil {
				t.Fatal(err)
			}
			if got := RenderPlan(steps); got != c.want {
				t.Errorf("plan:\n%s\nwant:\n%s", got, c.want)
			}
		})
	}
}

func TestBuildPlan_Rejects(t *testing.T) {
	if _, err := BuildPlan(MethodMSI, Env{GOOS: "windows", ProductCode: "{bad} & calc"}); err == nil {
		t.Error("a malformed ProductCode was accepted")
	}
	if _, err := BuildPlan("bogus", Env{}); err == nil {
		t.Error("an unknown method was accepted")
	}
}

func TestAgentDirs_OnlySentinelGoFolders(t *testing.T) {
	if got := AgentDirs("linux", "/usr/local/bin/sentinelgo", "/etc/config.json"); len(got) != 0 {
		t.Errorf("non-agent folders listed: %v", got)
	}
	if got := AgentDirs("windows", `C:\sentinelgo.exe`, `C:\config.json`); len(got) != 0 {
		t.Errorf("a volume root was listed: %v", got)
	}
	got := AgentDirs("windows", `C:\SentinelGo\sentinelgo.exe`, `C:\SENTINELGO\.sentinelgo\config.json`)
	if !slices.Equal(got, []string{`C:\SentinelGo`}) {
		t.Errorf("dedupe: %v", got)
	}
	// Since #636 the data is under Program Files; the old folder goes too.
	got = AgentDirs("windows", `C:\Program Files\SentinelGo\sentinelgo.exe`, `C:\Program Files\SentinelGo\.sentinelgo\config.json`)
	if !slices.Equal(got, []string{`C:\Program Files\SentinelGo`, `C:\SentinelGo`}) {
		t.Errorf("Program Files install: %v", got)
	}
}

func TestPackGUID(t *testing.T) {
	const guid = "{12345678-ABCD-EF01-2345-6789ABCDEF01}"
	p, err := PackGUID(guid)
	if err != nil || p != "87654321DCBA10FE32547698BADCFE10" {
		t.Fatalf("PackGUID = %q, %v", p, err)
	}
	back, err := UnpackGUID(p)
	if err != nil || back != guid {
		t.Errorf("UnpackGUID = %q, %v", back, err)
	}
	for _, uc := range UpgradeCodes {
		p, err := PackGUID(uc)
		if err != nil {
			t.Fatal(err)
		}
		if back, _ := UnpackGUID(p); back != uc {
			t.Errorf("round trip of %s gave %s", uc, back)
		}
	}
	if _, err := UnpackGUID("zz"); err == nil {
		t.Error("bad packed GUID accepted")
	}
}

func TestRunArgs_NeverHoldTheToken(t *testing.T) {
	o := SpawnOptions{
		Install: Install{Method: MethodMSI, ProductCode: "{11111111-2222-3333-4444-555555555555}"},
		Token:   testToken, ExePath: `C:\SentinelGo\sentinelgo.exe`, ConfigPath: `C:\SentinelGo\.sentinelgo\config.json`,
		Delay: StartDelay,
	}
	args := RunArgs(o)
	if strings.Contains(strings.Join(args, " "), testToken) {
		t.Fatalf("token on the command line: %v", args)
	}
	if !slices.Contains(args, "-token-stdin") || args[0] != RunCommand {
		t.Errorf("args = %v", args)
	}
	o.Install = Install{Method: MethodSystemd}
	if slices.Contains(RunArgs(o), "-token-stdin") {
		t.Error("the token is passed for a method that doesn't use it")
	}
}

type recorder struct {
	log   []string
	execs [][]string
	fail  map[string]bool
}

func (r *recorder) runner() Runner {
	return Runner{
		Exec: func(args []string) ([]byte, error) {
			r.execs = append(r.execs, args)
			if r.fail[args[0]] {
				return []byte("failed with " + strings.Join(args, " ")), errors.New("exit status 1603")
			}
			return nil, nil
		},
		RemoveFile:    func(p string) error { r.log = append(r.log, "rm "+p); return nil },
		RemoveAll:     func(p string) error { r.log = append(r.log, "rmall "+p); return nil },
		StopService:   func() error { return nil },
		DeleteService: func() error { return nil },
		Cleanup:       func() { r.log = append(r.log, "cleanup") },
		Sleep:         func(time.Duration) { r.log = append(r.log, "sleep") },
		Logf: func(f string, a ...any) {
			r.log = append(r.log, strings.TrimSpace(strings.ReplaceAll(fmt.Sprintf(f, a...), "\n", " ")))
		},
	}
}

func msiOpts() (RunOptions, Env) {
	o := RunOptions{
		Install: Install{Method: MethodMSI, ProductCode: "{11111111-2222-3333-4444-555555555555}"},
		ExePath: `C:\SentinelGo\sentinelgo.exe`, ConfigPath: `C:\SentinelGo\.sentinelgo\config.json`,
		Delay: time.Second, Token: testToken,
	}
	return o, Env{GOOS: "windows", ProductCode: o.Install.ProductCode, HasToken: true, ExePath: o.ExePath, ConfigPath: o.ConfigPath}
}

func TestRunPlan_TokenOnlyReachesMsiexec(t *testing.T) {
	r := &recorder{}
	o, e := msiOpts()
	if err := runPlan(o, e, r.runner()); err != nil {
		t.Fatal(err)
	}
	if len(r.execs) != 1 || !slices.Contains(r.execs[0], "UNINSTALL_TOKEN="+testToken) {
		t.Errorf("msiexec args = %v", r.execs)
	}
	if r.log[1] != "sleep" {
		t.Errorf("did not wait before acting: %v", r.log)
	}
	for _, l := range r.log {
		if strings.Contains(l, testToken) {
			t.Fatalf("token in the log: %q", l)
		}
	}
}

func TestRunPlan_FailedMsiexecRemovesNothing(t *testing.T) {
	r := &recorder{fail: map[string]bool{`C:\Windows\System32\msiexec.exe`: true}}
	o, e := msiOpts()
	err := runPlan(o, e, r.runner())
	if err == nil {
		t.Fatal("no error")
	}
	if strings.Contains(err.Error(), testToken) {
		t.Errorf("token in the error: %v", err)
	}
	for _, l := range r.log {
		if strings.HasPrefix(l, "rmall") || l == "cleanup" || strings.Contains(l, testToken) {
			t.Errorf("after a failed msiexec: %q", l)
		}
	}
}

func TestRunPlan_NonCriticalFailuresGoOn(t *testing.T) {
	r := &recorder{fail: map[string]bool{"systemctl": true}}
	o := RunOptions{Install: Install{Method: MethodSystemd}, ExePath: "/opt/sentinelgo/sentinelgo", ConfigPath: "/opt/sentinelgo/.sentinelgo/config.json"}
	e := Env{GOOS: "linux", ExePath: o.ExePath, ConfigPath: o.ConfigPath}
	if err := runPlan(o, e, r.runner()); err == nil {
		t.Error("failures not reported")
	}
	if !slices.Contains(r.log, "rmall /opt/sentinelgo") || !slices.Contains(r.log, "cleanup") {
		t.Errorf("stopped early: %v", r.log)
	}
}

type fakeRPC struct {
	fn     string
	params any
	answer string
	err    error
}

func (f *fakeRPC) RPC(_ context.Context, fn string, params, out any, _ ...supabase.CallOption) error {
	f.fn, f.params = fn, params
	if f.err != nil {
		return f.err
	}
	return json.Unmarshal([]byte(f.answer), out)
}

func TestGrant(t *testing.T) {
	ctx := context.Background()
	f := &fakeRPC{answer: `{"token":"` + testToken + `"}`}
	tok, err := Grant(ctx, f, nil, "task-1")
	if err != nil || tok != testToken || f.fn != GrantRPC {
		t.Fatalf("Grant = %q, %v (%s)", tok, err, f.fn)
	}
	if p, _ := json.Marshal(f.params); string(p) != `{"p_task_id":"task-1"}` {
		t.Errorf("params %s", p)
	}

	f = &fakeRPC{answer: `{"token":null}`}
	if tok, err := Grant(ctx, f, nil, "task-1"); err != nil || tok != "" {
		t.Errorf("protection off: %q, %v", tok, err)
	}

	f = &fakeRPC{err: &supabase.APIError{Status: 400, Code: "55000", Message: "task is not running"}}
	_, err = Grant(ctx, f, nil, "task-1")
	var refused *GrantRefusedError
	if !errors.As(err, &refused) || !strings.Contains(err.Error(), "uninstall grant refused: task is not running") {
		t.Errorf("refusal: %v", err)
	}

	f = &fakeRPC{err: &supabase.APIError{Status: 503, Message: "down"}}
	if _, err := Grant(ctx, f, nil, "task-1"); errors.As(err, &refused) {
		t.Errorf("a 503 counted as a refusal: %v", err)
	}
	if _, err := Grant(ctx, &fakeRPC{answer: `[]`}, nil, "task-1"); err == nil {
		t.Error("malformed answer accepted")
	}
	if _, err := Grant(ctx, &fakeRPC{}, nil, ""); err == nil {
		t.Error("no task id accepted")
	}
}

func TestSendReport(t *testing.T) {
	f := &fakeRPC{answer: `{"recorded":true}`}
	err := SendReport(context.Background(), f, nil, Report{Reason: ReasonConsole, TaskID: "t", Method: MethodMSI, AgentVersion: "5.1.0"})
	if err != nil || f.fn != ReportRPC {
		t.Fatal(err)
	}
	if p, _ := json.Marshal(f.params); string(p) != `{"p_payload":{"reason":"console","task_id":"t","method":"msi","agent_version":"5.1.0"}}` {
		t.Errorf("payload %s", p)
	}
}
