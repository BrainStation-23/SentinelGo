//go:build windows

package dialog

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

// windowTitle is the Task Dialog's title bar.
const windowTitle = "SentinelOps"

// linkScript is the only link the dialog has: View the script.
const linkScript = "script"

// maxField bounds one server-provided field in the dialog; the full text
// is in the console.
const maxField = 2000

// tdText is what the Task Dialog shows. Content may hold the one link the
// dialog itself adds; every server-provided part went through plain.
type tdText struct {
	Instruction string
	Content     string
	Expanded    string // "" hides Details
	Footer      string
	Allow       string // command link: "Allow\n<note>"
	Deny        string
}

// plain makes server text safe for a Task Dialog with links enabled: a "<"
// can't open an <a> tag, so a reason or name can't add a link of its own.
// Long text is cut.
func plain(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > maxField {
		s = clipTo(s, maxField) + "…"
	}
	return strings.ReplaceAll(s, "<", "<\u200b") // zero-width space: "<a" can't open a link
}

// clipTo cuts s to at most n bytes on a rune boundary.
func clipTo(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n]
}

// who is "Name (email)", either one, or fallback.
func who(name, email, fallback string) string {
	switch {
	case name != "" && email != "":
		return name + " (" + email + ")"
	case name != "":
		return name
	case email != "":
		return email
	}
	return fallback
}

// lineCount is how many lines a script has, for the dialog and viewer.
func lineCount(s string) int {
	if s == "" {
		return 0
	}
	return strings.Count(strings.TrimRight(s, "\r\n"), "\n") + 1
}

// requestContent is the body of a request's dialog: who asks, from which
// console, why and when, then the description and the script link.
func requestContent(a Ask, d *Details) string {
	var b strings.Builder
	if d.Phase == "confirm" {
		fmt.Fprintf(&b, "You asked to run this command, and %s approved it. Run it now?", plain(who(d.ApprovedBy, "", "IT")))
	} else {
		fmt.Fprintf(&b, "%s asks to run this command on your device.", plain(who(d.RequestedBy, d.RequestedByEmail, "IT")))
	}
	b.WriteString("\n")
	for _, f := range [][2]string{{"Console", d.Console}, {"Reason", d.Reason}, {"Requested", d.RequestedAt}} {
		if f[1] != "" {
			fmt.Fprintf(&b, "\n%s: %s", f[0], plain(f[1]))
		}
	}
	if d.Description != "" {
		fmt.Fprintf(&b, "\n\n%s", plain(d.Description))
	}
	if a.Script != "" {
		b.WriteString("\n\n" + scriptLink(a.Script))
	} else {
		b.WriteString("\n\nThis is a built-in agent command, not a script.")
	}
	return b.String()
}

// taskDialogText lays out a request. Without Details (a service that
// predates them) it shows Title and Message as they are.
func taskDialogText(a Ask) tdText {
	t := tdText{
		Footer: "Only you, signed in on this device, can approve this request.",
		Deny:   "Deny\nThe command won't run. IT sees that you declined.",
	}
	d := a.Details
	if d == nil {
		t.Instruction = plain(a.Title)
		t.Content = plain(a.Message)
		t.Allow = "Allow\nRuns with full administrator rights on this device."
		if a.Script != "" {
			t.Content += "\n\n" + scriptLink(a.Script)
		}
		return t
	}

	t.Instruction = plain(d.Command)
	if t.Instruction == "" {
		t.Instruction = plain(a.Title)
	}
	t.Content = requestContent(a, d)

	if d.GraceMinutes > 0 {
		t.Allow = fmt.Sprintf("Allow\nRuns in about %d minutes with full administrator rights.", d.GraceMinutes)
	} else {
		t.Allow = "Allow\nRuns shortly with full administrator rights."
	}

	var e []string
	if d.ScriptName != "" {
		e = append(e, "Script: "+plain(filepath.Base(d.ScriptName)))
	}
	if d.ScriptSHA256 != "" {
		e = append(e, "SHA-256: "+plain(d.ScriptSHA256)+" (verified)")
	}
	if v := variablesLine(a.Variables); v != "" {
		e = append(e, "Variables: "+plain(v))
	}
	if d.ExpiresAt != "" {
		e = append(e, "The request expires "+plain(d.ExpiresAt)+".")
	}
	t.Expanded = strings.Join(e, "\n")
	return t
}

func scriptLink(script string) string {
	return fmt.Sprintf(`<a href="%s">View the script</a>  (%d lines)`, linkScript, lineCount(script))
}

// variablesLine is a payload as "a = 1, b = x", keys sorted; anything but a
// JSON object is shown as it is, and "{}" or "" as nothing.
func variablesLine(js string) string {
	js = strings.TrimSpace(js)
	if js == "" || js == "{}" || js == "null" {
		return ""
	}
	var m map[string]json.RawMessage
	if json.Unmarshal([]byte(js), &m) != nil {
		return js
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		var s string
		if json.Unmarshal(m[k], &s) != nil {
			s = string(m[k])
		}
		parts = append(parts, k+" = "+s)
	}
	return strings.Join(parts, ", ")
}

// viewerFacts is the viewer's line under the file name.
func viewerFacts(a Ask) (facts string, highlight bool) {
	name := ""
	sha := ""
	if a.Details != nil {
		name, sha = a.Details.ScriptName, a.Details.ScriptSHA256
	}
	lang := "Script"
	switch strings.ToLower(filepath.Ext(name)) {
	case ".ps1", ".psm1":
		lang, highlight = "PowerShell", true
	case ".cmd", ".bat":
		lang = "Batch"
	}
	if len(a.Script) > maxHighlight {
		highlight = false
	}
	parts := []string{lang, fmt.Sprintf("%d lines", lineCount(a.Script)), fmt.Sprintf("%.1f KB", float64(len(a.Script))/1024), "runs with full administrator rights"}
	if len(sha) == 64 {
		parts = append(parts, "SHA-256 "+sha[:8]+"…"+sha[56:]+" verified")
	}
	if !highlight && lang == "PowerShell" {
		parts = append(parts, "too large to highlight")
	}
	return strings.Join(parts, "  ·  "), highlight
}

// maxHighlight is the largest script the viewer colours; a larger one is
// shown plain, so it opens quickly.
const maxHighlight = 256 << 10
