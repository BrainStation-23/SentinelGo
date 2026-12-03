//go:build linux

package internal

import (
	"errors"
	"strings"
	"testing"
)

func fakeLoginctl(t *testing.T, seat, session string, fail bool) *[]string {
	t.Helper()
	old := loginctl
	t.Cleanup(func() { loginctl = old })
	var calls []string
	loginctl = func(args ...string) (string, error) {
		calls = append(calls, strings.Join(args, " "))
		if fail {
			return "", errors.New("no systemd")
		}
		if args[0] == "show-seat" {
			return seat, nil
		}
		return session, nil
	}
	return &calls
}

func TestLinuxConsoleLocked(t *testing.T) {
	for _, tc := range []struct {
		name, seat, session string
		fail                bool
		locked, known       bool
	}{
		{"locked", "ActiveSession=3\n", "User=12345\nLockedHint=yes\n", false, true, true},
		{"unlocked", "ActiveSession=3\n", "User=12345\nLockedHint=no\n", false, false, true},
		{"no hint", "ActiveSession=3\n", "User=12345\n", false, false, false},
		{"another user", "ActiveSession=3\n", "User=999\nLockedHint=yes\n", false, false, false},
		{"no active session", "ActiveSession=\n", "", false, false, false},
		{"odd session id", "ActiveSession=../3\n", "", false, false, false},
		{"no loginctl", "", "", true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := fakeLoginctl(t, tc.seat, tc.session, tc.fail)
			locked, known := linuxConsoleLocked("12345")
			if locked != tc.locked || known != tc.known {
				t.Fatalf("locked, known = %v, %v; want %v, %v", locked, known, tc.locked, tc.known)
			}
			if len(*calls) > 1 && (*calls)[1] != "show-session 3 -p User -p LockedHint" {
				t.Errorf("second call = %q", (*calls)[1])
			}
		})
	}
}

func TestLinuxConsoleSession(t *testing.T) {
	for _, tc := range []struct {
		name, seat, session string
		fail                bool
		wantID              string
		ok                  bool
	}{
		{"local user", "ActiveSession=3\n", "User=12345\nState=active\nRemote=no\nClass=user\n", false, "12345", true},
		{"login screen", "ActiveSession=c1\n", "User=120\nState=active\nRemote=no\nClass=greeter\n", false, "", false},
		{"remote", "ActiveSession=3\n", "User=12345\nState=active\nRemote=yes\nClass=user\n", false, "", false},
		{"not active", "ActiveSession=3\n", "User=12345\nState=online\nRemote=no\nClass=user\n", false, "", false},
		{"root", "ActiveSession=3\n", "User=0\nState=active\nRemote=no\nClass=user\n", false, "", false},
		{"no active session", "ActiveSession=\n", "", false, "", false},
		{"odd session id", "ActiveSession=3 4\n", "", false, "", false},
		{"no loginctl", "", "", true, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := fakeLoginctl(t, tc.seat, tc.session, tc.fail)
			s, ok := linuxConsoleSession()
			if ok != tc.ok || s.ID != tc.wantID {
				t.Fatalf("session = %+v, %v; want %q, %v", s, ok, tc.wantID, tc.ok)
			}
			if ok && s.User == "" {
				t.Error("no user name")
			}
			if len(*calls) > 0 && (*calls)[0] != "show-seat seat0 -p ActiveSession" {
				t.Errorf("first call = %q", (*calls)[0])
			}
		})
	}
}
