//go:build linux

package internal

import (
	"context"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"time"

	"sentinelgo/internal/binpath"
	"sentinelgo/internal/mdmenroll"
)

// consoleSession is the session at the console; a var so tests can set it.
var consoleSession = linuxConsoleSession

// loginctl runs `loginctl args...`; a var so tests can fake it.
var loginctl = func(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, binpath.Resolve("loginctl"), args...).Output() // #nosec G204 -- fixed tool, fixed arguments plus a session id loginctl gave us
	return string(out), err
}

// linuxConsoleSession is the active session on seat0, the machine's own
// screen and keyboard (#587): a local user session, not a remote one or the
// login screen. Its ID is the uid, which is how the session helpers report
// their session on Linux; the user is the account name, as os_users lists it.
func linuxConsoleSession() (mdmenroll.Session, bool) {
	out, err := loginctl("show-seat", "seat0", "-p", "ActiveSession")
	if err != nil {
		return mdmenroll.Session{}, false
	}
	id := props(out)["ActiveSession"]
	if id == "" || strings.ContainsAny(id, " /\\") {
		return mdmenroll.Session{}, false
	}
	out, err = loginctl("show-session", id, "-p", "User", "-p", "State", "-p", "Remote", "-p", "Class")
	if err != nil {
		return mdmenroll.Session{}, false
	}
	p := props(out)
	if p["State"] != "active" || p["Remote"] != "no" || p["Class"] != "user" {
		return mdmenroll.Session{}, false
	}
	if _, err := strconv.ParseUint(p["User"], 10, 32); err != nil || p["User"] == "0" {
		return mdmenroll.Session{}, false
	}
	name := p["User"]
	if u, err := user.LookupId(p["User"]); err == nil {
		name = u.Username
	}
	return mdmenroll.Session{ID: p["User"], User: name}, true
}

// consoleLocked is whether the console session's screen is locked; a var so
// tests can set it.
var consoleLocked = linuxConsoleLocked

// linuxConsoleLocked reads LockedHint of the active session on seat0, which
// the desktop sets while its lock screen shows (GNOME, KDE and others
// through logind). uid is the session ID linuxConsoleSession returned;
// known is false when the active session isn't that user's or logind
// doesn't say.
func linuxConsoleLocked(uid string) (locked, known bool) {
	out, err := loginctl("show-seat", "seat0", "-p", "ActiveSession")
	if err != nil {
		return false, false
	}
	id := props(out)["ActiveSession"]
	if id == "" || strings.ContainsAny(id, " /\\") {
		return false, false
	}
	out, err = loginctl("show-session", id, "-p", "User", "-p", "LockedHint")
	if err != nil {
		return false, false
	}
	p := props(out)
	if p["User"] != uid {
		return false, false
	}
	switch p["LockedHint"] {
	case "yes":
		return true, true
	case "no":
		return false, true
	}
	return false, false
}

// props reads loginctl's Key=Value lines.
func props(out string) map[string]string {
	kv := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			kv[k] = v
		}
	}
	return kv
}
