package cli

import (
	"context"
	"errors"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"sentinelgo/internal/buildflavor"
	"sentinelgo/internal/config"
	"sentinelgo/internal/consent"
	"sentinelgo/internal/consent/dialog"
	"sentinelgo/internal/dlp/channel"
	"sentinelgo/internal/dlp/channel/clipboard"
	"sentinelgo/internal/dlp/desktopproxy"
	"sentinelgo/internal/dlp/filedlp"
	"sentinelgo/internal/dlp/ipc"
	"sentinelgo/internal/dlp/notify"
	"sentinelgo/internal/dlp/prompt"
	"sentinelgo/internal/dlp/session"
	"sentinelgo/internal/mdmenroll"
	"sentinelgo/internal/tray"
)

// DLPSessionCommand is the hidden subcommand the service launches in each
// interactive user session.
const DLPSessionCommand = "dlp-session"

// maxHelperLogBytes is where the helper log is rotated (one old copy kept).
const maxHelperLogBytes = 5 << 20

// RunDLPSession runs the per-user session helper until the service tells it
// to stop or it is signalled. It enforces DLP when there is a policy and
// shows the admin's notifications (notify-user) either way. It deliberately takes no process lock and
// reads no config.json (it holds no credentials), and logs to a per-user
// file. Clipboard content is never logged.
func RunDLPSession() int {
	if f := openHelperLog(); f != nil {
		defer func() { _ = f.Close() }()
		log.SetOutput(f)
	}
	log.Printf("DLP helper %s starting (pid %d)", config.Version, os.Getpid())

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// One helper per user session: a systemd unit and an XDG autostart entry
	// (or a manual run) may both start one. The second waits as a standby
	// and takes over if the first dies, so a crash isn't left unrecovered.
	release, err := waitForHelperLock(ctx)
	if err != nil {
		log.Printf("DLP helper: single-instance lock unavailable, continuing: %v", err)
	} else if release == nil {
		return 0 // stopped while on standby
	} else {
		defer release()
	}
	// Linux: the upload redirect is the user's desktop proxy (#426). A
	// helper that was killed left it set: put the user's setting back now,
	// also in the read-only build, which never sets it (#547); the service
	// asks again while it inspects uploads.
	var setProxy func(string) error
	if dp := desktopproxy.New(); dp != nil {
		if err := dp.Clear(); err != nil {
			log.Printf("DLP helper: could not restore the desktop proxy: %v", err)
		}
		setProxy = dp.Set
	}
	o := helperOptions(setProxy)
	err = session.RunHelper(ctx, o)
	if err != nil {
		log.Printf("DLP helper stopped: %v", err)
		return 1
	}
	log.Printf("DLP helper exiting")
	return 0
}

// helperOptions is what the helper does for this build. The override prompt
// and the upload redirect (setProxy, nil off Linux) only exist where DLP may
// block, and the MDM enrollment hooks only where mdm-enroll is built in:
// not in the read-only build (#547).
func helperOptions(setProxy func(string) error) session.HelperOptions {
	o := session.HelperOptions{
		Addr:      ipc.DefaultAddress,
		Version:   config.Version,
		Channels:  append([]channel.Channel{clipboard.New()}, filedlp.UserFolderChannels()...),
		Notify:    notify.Show,
		Readiness: notify.Readiness,
	}
	if buildflavor.DLPEnforcement {
		o.AskOverride = func(ctx context.Context, a ipc.AskOverride) (string, string, error) {
			ans, err := prompt.Show(ctx, prompt.Ask{Title: a.Title, Message: a.Message, CanOverride: a.CanOverride, CanRequest: a.CanRequest})
			return ans.Choice, ans.Reason, err
		}
		o.SetProxy = setProxy
	}
	if consent.PromptSupported() {
		// The command consent dialog (#581), only where it's supported and
		// commands a person starts can run (not the read-only build).
		o.AskConsent = func(ctx context.Context, a ipc.AskConsent) (string, error) {
			return dialog.Show(ctx, dialog.Ask{Title: a.Title, Message: a.Message, Script: a.Script, Variables: a.Variables, Details: a.Details})
		}
		// The badge while requests wait (#581), in its own process.
		o.NewTray = func(open func()) session.TrayBadge { return tray.NewManager(open) }
	}
	if dialog.Available() {
		// The first-connect question before a self-service enrollment
		// (#631), in every build: it comes before the agent is enrolled.
		o.AskConnect = askConnect
	}
	if buildflavor.NotifyUser {
		// notify-user's modal mode (#600): an admin's message in a native
		// dialog that waits for the user.
		o.ShowMessage = showModalMessage
	}
	if buildflavor.MDMEnroll {
		// mdm-enroll presents the enrollment profile in the user's session
		// (#350) and offers Enroll now until the Mac is enrolled (#545).
		o.OpenProfile = mdmenroll.OpenProfileForUser
		o.OfferEnroll = mdmenroll.OfferEnrollForUser
		// mdm-enroll opens the Windows enrollment link when silent enrollment fails (#356).
		o.OpenURL = mdmenroll.OpenURLForUser
	}
	return o
}

// helperLockRetry is how often a standby helper retries the lock.
var helperLockRetry = 5 * time.Second

// waitForHelperLock takes the session's helper lock, waiting as a standby
// while another helper holds it. It returns a nil release (and nil error)
// when ctx ends first.
func waitForHelperLock(ctx context.Context) (func(), error) {
	for logged := false; ; {
		release, ok, err := session.AcquireHelperLock()
		if err != nil || ok {
			return release, err
		}
		if !logged {
			log.Printf("DLP helper: another helper runs in this session; standing by")
			logged = true
		}
		select {
		case <-ctx.Done():
			return nil, nil
		case <-time.After(helperLockRetry):
		}
	}
}

// openHelperLog opens the per-user helper log (rotating it past
// maxHelperLogBytes), or returns nil to keep logging to stderr.
func openHelperLog() io.WriteCloser {
	dir, err := os.UserCacheDir()
	if err != nil {
		return nil
	}
	dir = filepath.Join(dir, "SentinelGo")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil
	}
	path := filepath.Join(dir, "dlp-session.log")
	if fi, err := os.Stat(path); err == nil && fi.Size() > maxHelperLogBytes {
		_ = os.Rename(path, path+".1")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) // #nosec G304 -- path is under the user's own cache dir
	if err != nil {
		return nil
	}
	return f
}

// The first-connect question's buttons. Don't connect is first, so it is
// the default: Return never connects the device by accident.
const (
	connectDecline = "Don't connect"
	connectAccept  = "Connect"
)

// askConnect asks whether to connect this device to a console (#631) with
// the native dialog: ipc.ConnectYes, ipc.ConnectNo, or "" when the user
// closed it. The dialog closes itself when ctx ends.
func askConnect(ctx context.Context, a ipc.AskConnect) (string, error) {
	choice, err := dialog.Confirm(ctx, dialog.Confirmation{
		Title: a.Title, Body: a.Message, Decline: connectDecline, Accept: connectAccept,
	})
	if errors.Is(err, dialog.ErrNoAnswer) {
		return "", nil
	}
	return connectChoice(choice), err
}

// connectChoice maps the clicked button to the answer's choice.
func connectChoice(button string) string {
	switch button {
	case connectAccept:
		return ipc.ConnectYes
	case connectDecline:
		return ipc.ConnectNo
	}
	return ""
}

// showModalMessage shows a notify-user modal (#600) with the native dialog;
// the notification level critical is the dialog's error icon.
func showModalMessage(ctx context.Context, m ipc.ShowMessage) (string, error) {
	level := dialog.LevelInfo
	switch m.Level {
	case ipc.LevelWarning:
		level = dialog.LevelWarning
	case ipc.LevelCritical:
		level = dialog.LevelError
	}
	return dialog.ShowMessage(ctx, dialog.Msg{
		Title: m.Title, Body: m.Message, Level: level, Buttons: m.Buttons,
		Timeout: time.Duration(m.TimeoutSeconds) * time.Second,
	})
}
