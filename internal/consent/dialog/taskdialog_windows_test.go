//go:build windows

package dialog

import (
	"encoding/binary"
	"os"
	"os/exec"
	"strings"
	"testing"
	"unsafe"
)

func bitlocker() Ask {
	return Ask{
		Title:     `IT request: "Get BitLocker recovery key"`,
		Message:   "legacy message",
		Script:    "$a = 1\n# two\nWrite-Output $a\n",
		Variables: `{"drive_letter": "C", "all_volumes": true}`,
		Details: &Details{
			Command:          "Get BitLocker recovery key",
			Description:      "Read the recovery password.",
			Phase:            "approve",
			RequestedBy:      "Tanjil",
			RequestedByEmail: "tanjil@example.com",
			Reason:           "Hi we need to recover your key",
			RequestedAt:      "2 Dec 2026, 13:13",
			ExpiresAt:        "5 Dec 2026, 13:13",
			GraceMinutes:     30,
			ScriptName:       "get-bitlocker-recovery-key.ps1",
			ScriptSHA256:     strings.Repeat("ab", 32),
		},
	}
}

func TestTaskDialogText_Request(t *testing.T) {
	got := taskDialogText(bitlocker())
	if got.Instruction != "Get BitLocker recovery key" {
		t.Errorf("Instruction = %q", got.Instruction)
	}
	for _, want := range []string{
		"Tanjil (tanjil@example.com) asks to run this command on your device.",
		"Reason: Hi we need to recover your key",
		"Requested: 2 Dec 2026, 13:13",
		"Read the recovery password.",
		`<a href="script">View the script</a>  (3 lines)`,
	} {
		if !strings.Contains(got.Content, want) {
			t.Errorf("Content lacks %q:\n%s", want, got.Content)
		}
	}
	if got.Allow != "Allow\nRuns in about 30 minutes with full administrator rights." {
		t.Errorf("Allow = %q", got.Allow)
	}
	if !strings.HasPrefix(got.Deny, "Deny\n") {
		t.Errorf("Deny = %q", got.Deny)
	}
	for _, want := range []string{
		"Script: get-bitlocker-recovery-key.ps1",
		"SHA-256: " + strings.Repeat("ab", 32) + " (verified)",
		"Variables: all_volumes = true, drive_letter = C",
		"The request expires 5 Dec 2026, 13:13.",
	} {
		if !strings.Contains(got.Expanded, want) {
			t.Errorf("Expanded lacks %q:\n%s", want, got.Expanded)
		}
	}
}

// Server text can't add a link: only the dialog's own View the script is
// one, whatever the reason or names say.
func TestTaskDialogText_ServerTextCantAddLinks(t *testing.T) {
	a := bitlocker()
	a.Details.Reason = `<a href="x">click</a>`
	a.Details.RequestedBy = `<A HREF="y">IT</A>`
	a.Details.Description = "<a href=z>more</a>"
	got := taskDialogText(a)
	all := got.Instruction + got.Content + got.Expanded
	if n := strings.Count(strings.ToLower(all), "<a "); n != 1 {
		t.Errorf("%d links, want only the dialog's own:\n%s", n, all)
	}
}

func TestTaskDialogText_Confirm(t *testing.T) {
	a := bitlocker()
	a.Details.Phase = "confirm"
	a.Details.ApprovedBy = "Ann Admin (ann@example.com)"
	got := taskDialogText(a)
	if !strings.Contains(got.Content, "You asked to run this command, and Ann Admin (ann@example.com) approved it. Run it now?") {
		t.Errorf("Content = %q", got.Content)
	}
}

func TestTaskDialogText_NativeCommand(t *testing.T) {
	a := bitlocker()
	a.Script = ""
	a.Details.ScriptName, a.Details.ScriptSHA256 = "", ""
	got := taskDialogText(a)
	if strings.Contains(got.Content, "<a ") || !strings.Contains(got.Content, "built-in agent command") {
		t.Errorf("Content = %q", got.Content)
	}
	if strings.Contains(got.Expanded, "Script:") || strings.Contains(got.Expanded, "SHA-256") {
		t.Errorf("Expanded = %q", got.Expanded)
	}
}

// A service that predates Details sends Title and Message only.
func TestTaskDialogText_NoDetails(t *testing.T) {
	a := bitlocker()
	a.Details = nil
	got := taskDialogText(a)
	if got.Instruction != a.Title || !strings.HasPrefix(got.Content, "legacy message") || !strings.Contains(got.Content, "View the script") {
		t.Errorf("got %+v", got)
	}
	if got.Expanded != "" {
		t.Errorf("Expanded = %q", got.Expanded)
	}
}

func TestPlain_CutsLongText(t *testing.T) {
	got := plain(strings.Repeat("é", maxField))
	if len(got) > maxField+len("…") || !strings.HasSuffix(got, "…") {
		t.Errorf("len = %d", len(got))
	}
}

func TestVariablesLine(t *testing.T) {
	for in, want := range map[string]string{
		"":                        "",
		"{}":                      "",
		`{"b": 2, "a": "x"}`:      "a = x, b = 2",
		`{"o": {"k": [1]}}`:       `o = {"k": [1]}`,
		`["not", "an", "object"]`: `["not", "an", "object"]`,
	} {
		if got := variablesLine(in); got != want {
			t.Errorf("variablesLine(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestViewerFacts(t *testing.T) {
	facts, hl := viewerFacts(bitlocker())
	if !hl || !strings.HasPrefix(facts, "PowerShell  ·  3 lines") || !strings.Contains(facts, "SHA-256 abababab…abababab verified") {
		t.Errorf("facts = %q, highlight = %v", facts, hl)
	}
	a := bitlocker()
	a.Details.ScriptName = "fix.cmd"
	if facts, hl := viewerFacts(a); hl || !strings.HasPrefix(facts, "Batch") {
		t.Errorf("cmd: facts = %q, highlight = %v", facts, hl)
	}
	a = bitlocker()
	a.Script = strings.Repeat("x", maxHighlight+1)
	if facts, hl := viewerFacts(a); hl || !strings.Contains(facts, "too large to highlight") {
		t.Errorf("large: facts = %q, highlight = %v", facts, hl)
	}
}

// TASKDIALOGCONFIG is pack(1): 160 bytes with 8-byte pointers, 96 with 4.
func TestBuildConfig_Layout(t *testing.T) {
	c := buildConfig(consentSpec(taskDialogText(bitlocker())), iconSecurityWarning, 7)
	want := 96
	if unsafe.Sizeof(uintptr(0)) == 8 {
		want = 160
	}
	if len(c.b) != want || int(binary.LittleEndian.Uint32(c.b)) != want {
		t.Fatalf("config is %d bytes (cbSize %d), want %d", len(c.b), binary.LittleEndian.Uint32(c.b), want)
	}
	if unsafe.Sizeof(uintptr(0)) != 8 {
		return
	}
	if got := binary.LittleEndian.Uint32(c.b[20:]); got != tdfEnableHyperlinks|tdfAllowDialogCancellation|tdfUseCommandLinks|tdfSizeToContent {
		t.Errorf("dwFlags = %#x", got)
	}
	if got := binary.LittleEndian.Uint32(c.b[60:]); got != 2 {
		t.Errorf("cButtons = %d", got)
	}
	if got := binary.LittleEndian.Uint32(c.b[72:]); got != idDeny {
		t.Errorf("nDefaultButton = %d, want Deny", got)
	}
	if got := binary.LittleEndian.Uint64(c.b[148:]); got != 7 {
		t.Errorf("lpCallbackData = %d", got)
	}
	if len(c.buttons) != 24 || binary.LittleEndian.Uint32(c.buttons) != idAllow || binary.LittleEndian.Uint32(c.buttons[12:]) != idDeny {
		t.Errorf("buttons = %v", c.buttons)
	}
}

// A message (#600) has the level's icon, its buttons in order with the
// first the default, and no links: its text is shown as written.
func TestMessageSpec(t *testing.T) {
	s := messageSpec(Msg{Title: "Restart", Body: `<a href="x">Save</a>`, Level: LevelWarning, Buttons: []string{"Save now", "Later"}})
	if s.Instruction != "Restart" || s.Content != `<a href="x">Save</a>` || len(s.Icons) != 1 || s.Icons[0] != iconWarning {
		t.Errorf("spec = %+v", s)
	}
	if len(s.Buttons) != 2 || s.Buttons[0] != (tdButton{idFirstMessageButton, "Save now"}) ||
		s.Buttons[1] != (tdButton{idFirstMessageButton + 1, "Later"}) || s.Default != idFirstMessageButton {
		t.Errorf("buttons = %+v, default %d", s.Buttons, s.Default)
	}
	if s.Flags&tdfEnableHyperlinks != 0 || s.Flags&tdfAllowDialogCancellation == 0 {
		t.Errorf("flags = %#x", s.Flags)
	}
	for level, icon := range map[string]uintptr{LevelInfo: iconInformation, LevelError: iconError, "other": iconInformation} {
		if got := messageSpec(Msg{Level: level, Buttons: []string{"OK"}}).Icons[0]; got != icon {
			t.Errorf("%s icon = %#x, want %#x", level, got, icon)
		}
	}

	c := buildConfig(s, s.Icons[0], 3)
	if unsafe.Sizeof(uintptr(0)) != 8 {
		return
	}
	if got := binary.LittleEndian.Uint32(c.b[60:]); got != 2 {
		t.Errorf("cButtons = %d", got)
	}
	if got := binary.LittleEndian.Uint32(c.b[72:]); got != idFirstMessageButton {
		t.Errorf("nDefaultButton = %d", got)
	}
	if got := binary.LittleEndian.Uint64(c.b[124:]); got != 0 {
		t.Errorf("pszFooterIcon = %#x, want none without a footer", got)
	}
}

// TaskDialogIndirect is only in Common Controls v6; the activation context
// must find it although the test binary has no manifest.
func TestTaskDialogLoads(t *testing.T) {
	if proc, actx, err := taskDialog(); err != nil || proc == 0 || actx == 0 {
		t.Fatalf("taskDialog() = %#x, %#x, %v", proc, actx, err)
	}
}

// The viewer's PowerShell must parse; it is only run when someone clicks.
func TestViewerScriptParses(t *testing.T) {
	ps, err := exec.LookPath("powershell")
	if err != nil {
		t.Skip("no Windows PowerShell")
	}
	cmd := exec.Command(ps, "-NoProfile", "-NonInteractive", "-Command",
		`$e = $null; [void][System.Management.Automation.Language.Parser]::ParseInput($env:SG_SRC, [ref]$null, [ref]$e); $e | ForEach-Object { $_.Message }`)
	cmd.Env = append(os.Environ(), "SG_SRC="+viewerScript)
	out, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "" {
		t.Errorf("viewer script doesn't parse: %v\n%s", err, out)
	}
}

// The Windows dialog names the console that asks.
func TestTaskDialogText_Console(t *testing.T) {
	d := &Details{Command: "Clear cache", RequestedBy: "Rahim", Console: "console.example.com"}
	if got := taskDialogText(Ask{Title: "t", Details: d}).Content; !strings.Contains(got, "Console: console.example.com") {
		t.Errorf("content doesn't name the console:\n%s", got)
	}
}
