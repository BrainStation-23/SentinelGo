package cli

import (
	"testing"

	"sentinelgo/internal/buildflavor"
	"sentinelgo/internal/consent/dialog"
	"sentinelgo/internal/dlp/ipc"
	"sentinelgo/internal/mdmenroll"
)

// The helper gets the override prompt, the proxy setter and the MDM hooks
// only in a build that has those features (#547).
func TestHelperOptions(t *testing.T) {
	set := func(string) error { return nil }
	o := helperOptions(set)
	if o.Notify == nil || o.Readiness == nil || len(o.Channels) == 0 {
		t.Fatalf("missing the basics: %+v", o)
	}
	if got := o.AskOverride != nil && o.SetProxy != nil; got != buildflavor.DLPEnforcement {
		t.Errorf("override prompt and proxy = %v, want %v", got, buildflavor.DLPEnforcement)
	}
	// The platform may have no profile hook (Linux); the build decides the rest.
	if want := buildflavor.MDMEnroll && mdmenroll.OpenProfileForUser != nil; (o.OpenProfile != nil) != want {
		t.Errorf("MDM profile hook set = %v, want %v", o.OpenProfile != nil, want)
	}
	if o := helperOptions(nil); o.SetProxy != nil {
		t.Error("a proxy setter without a desktop proxy")
	}
	// The first-connect question (#631) is in every build, wherever a
	// dialog can be shown.
	if (o.AskConnect != nil) != dialog.Available() {
		t.Errorf("connect question set = %v, want %v", o.AskConnect != nil, dialog.Available())
	}
}

// The clicked button is the answer; Don't connect comes first, so it is the
// default button.
func TestConnectChoice(t *testing.T) {
	for button, want := range map[string]string{
		connectAccept: ipc.ConnectYes, connectDecline: ipc.ConnectNo, "": "", "OK": "",
	} {
		if got := connectChoice(button); got != want {
			t.Errorf("connectChoice(%q) = %q, want %q", button, got, want)
		}
	}
	if connectDecline != "Don't connect" || connectAccept != "Connect" {
		t.Errorf("buttons %q / %q", connectDecline, connectAccept)
	}
}
