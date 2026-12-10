package internal

import (
	"bytes"
	"context"
	"log"
	"net/url"

	"sentinelgo/internal/buildflavor"
	"sentinelgo/internal/config"
	"sentinelgo/internal/consent"
	"sentinelgo/internal/dlp/ipc"
	"sentinelgo/internal/dlp/session"
	"sentinelgo/internal/sanitize"
	tasksvc "sentinelgo/internal/service/task"
	"sentinelgo/internal/supabase"
)

// maxConsentScript is the largest script shown in a consent dialog, the
// same limit the executor downloads (10 MB).
const maxConsentScript = 10 << 20

// startConsent asks the device's owner about command requests on each task
// poll (#581). It runs in every full build; each pass checks
// consent.Enforced, which needs a device that can show the dialog
// (consent.PromptSupported), so a dialog tool installed later is picked up.
func (mi *MainIntegration) startConsent(tm *tasksvc.TaskManager) {
	if !buildflavor.Scripts || mi.cfg.Path == "" {
		return
	}
	cfg := mi.cfg
	retry := func(ctx context.Context, fn func() error) error {
		if mi.authSvc == nil {
			return fn()
		}
		return mi.authSvc.DoWithAuthRetry(ctx, cfg, fn)
	}
	modePath := consent.ModePath(cfg.Path)
	r := &consent.Runner{
		RPC:     supabase.FromConfig(cfg),
		Retry:   retry,
		Store:   consent.NewStore(consent.StorePath(cfg.Path)),
		Asker:   consentAsker{mi: mi},
		Locked:  consoleLocked,
		Console: consentConsoleHost(cfg.ConsoleURL, cfg.SupabaseURL),
		Enabled: func() bool { return consent.Enforced(consent.LoadMode(modePath)) },
		Download: func(ctx context.Context, path string) ([]byte, error) {
			return downloadCommandScript(ctx, cfg, retry, path)
		},
	}
	tm.SetAfterPoll(func(ctx context.Context) {
		if err := r.Poll(ctx); err != nil {
			log.Printf("Consent: %v", sanitize.ForLog(err.Error()))
		}
	})
	mi.mu.Lock()
	mi.consentRunner = r
	mi.mu.Unlock()
	// Ask again right after the owner signs in or unlocks (#581).
	if mi.runCtx != nil {
		go r.Watch(mi.runCtx, consent.WatchInterval)
	}
}

// consentTrayOpened is a click on the consent badge in a session, as the
// session service identified it. It runs on the helper's read loop, so the
// work goes to its own goroutine.
func (mi *MainIntegration) consentTrayOpened(sessionID string) {
	mi.mu.Lock()
	r, ctx := mi.consentRunner, mi.runCtx
	mi.mu.Unlock()
	if r == nil || ctx == nil {
		return
	}
	go r.Open(ctx, sessionID)
}

// downloadCommandScript reads a script from the command-scripts bucket.
func downloadCommandScript(ctx context.Context, cfg *config.Config, retry func(context.Context, func() error) error, path string) ([]byte, error) {
	var buf bytes.Buffer
	err := retry(ctx, func() error {
		buf.Reset()
		_, err := supabase.FromConfig(cfg).Download(ctx, "command-scripts", path, true, &buf, maxConsentScript)
		return err
	})
	return buf.Bytes(), err
}

// consentAsker reaches the owner through the session helpers.
type consentAsker struct{ mi *MainIntegration }

func (a consentAsker) sessions() session.Service {
	a.mi.mu.Lock()
	defer a.mi.mu.Unlock()
	return a.mi.sessions
}

// ConsoleUser is the console session and the user the OS reports for its
// helper's connection, never a name the helper sent.
func (a consentAsker) ConsoleUser() (string, string, bool) {
	sup := a.sessions()
	if sup == nil {
		return "", "", false
	}
	console, ok := consoleSession()
	if !ok {
		return "", "", false
	}
	for _, s := range sup.Sessions() {
		if s.SessionID == console.ID && s.User != "" && s.Capabilities != nil {
			return s.SessionID, s.User, true
		}
	}
	return "", "", false
}

// Badge shows the consent badge in a session (#581).
func (a consentAsker) Badge(sessionID string, count int, tooltip string) error {
	sup := a.sessions()
	if sup == nil {
		return session.ErrNoHelper
	}
	return sup.SetTray(sessionID, ipc.Tray{Count: count, Tooltip: tooltip})
}

func (a consentAsker) Ask(ctx context.Context, sessionID string, p consent.Prompt) (string, error) {
	sup := a.sessions()
	if sup == nil {
		return "", session.ErrNoHelper
	}
	return sup.AskConsent(ctx, sessionID, ipc.AskConsent{ID: p.ID, Title: p.Title, Message: p.Message, Script: p.Script, Variables: p.Variables, Details: p.Details})
}

// consentConsoleHost is the host the consent prompts name as the asking
// console: the console the agent enrolled through, else its API server
// (an agent installed with SERVER_URL has no console address). "" when
// neither parses.
func consentConsoleHost(consoleURL, serverURL string) string {
	for _, raw := range []string{consoleURL, serverURL} {
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
	}
	return ""
}
