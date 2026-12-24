package service

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"sentinelgo/internal/dlp/channel"
	"sentinelgo/internal/dlp/events"
	"sentinelgo/internal/dlp/ipc"
	"sentinelgo/internal/dlp/session"
	"sentinelgo/internal/enrollment"
)

// First-connect question (#631). Vars so tests can stub them.
var (
	// newConnectSessions starts the session helpers that ask the question.
	newConnectSessions = session.New
	// helperWait is how long one attempt waits for a signed-in user's
	// helper to connect before it gives up until the next attempt.
	helperWait = 2 * time.Minute
	// helperPoll is how often it looks for one meanwhile.
	helperPoll = 2 * time.Second
)

// askConnectTimeout bounds one question: the helper's own limit
// (askConnectWait, 10 minutes) and a little more for the answer to arrive.
const askConnectTimeout = 11 * time.Minute

// firstConnect asks the signed-in user before a self-service enrollment
// connects (#631). The agent isn't running yet, so it starts the session
// helpers itself, only when there is something to ask, and keeps them for
// the next attempt; stop ends them before the agent starts its own.
type firstConnect struct {
	ctx context.Context // the service's: the helpers live until it ends or stop

	mu  sync.Mutex
	sup session.Service
}

func newFirstConnect(ctx context.Context) *firstConnect { return &firstConnect{ctx: ctx} }

// confirm is the enrollment.Confirm hook: it shows the question to every
// signed-in user and returns the first choice.
func (f *firstConnect) confirm(ctx context.Context, q enrollment.Question) (bool, error) {
	sup := f.sessions()
	title, message := connectText(q)
	a := ipc.AskConnect{Title: title, Message: message}

	wait := time.NewTimer(helperWait)
	defer wait.Stop()
	for {
		askCtx, cancel := context.WithTimeout(ctx, askConnectTimeout)
		choice, err := sup.AskConnect(askCtx, a)
		cancel()
		switch {
		case err == nil:
			return choice == ipc.ConnectYes, nil
		case !errors.Is(err, session.ErrNoHelper):
			return false, err
		}
		// No helper yet: they start in each session once the supervisor
		// is up, or no one is signed in.
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-wait.C:
			return false, errors.New("no one is signed in to answer")
		case <-time.After(helperPoll):
		}
	}
}

// sessions starts the helpers on first use.
func (f *firstConnect) sessions() session.Service {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.sup == nil {
		f.sup = newConnectSessions(discardEvents{})
		f.sup.Apply(f.ctx, nil) // no DLP policy: the helpers only show dialogs
	}
	return f.sup
}

// stop ends the helpers, if any were started. Safe to call more than once.
func (f *firstConnect) stop() {
	f.mu.Lock()
	sup := f.sup
	f.sup = nil
	f.mu.Unlock()
	if sup != nil {
		sup.Stop()
	}
}

// connectText is the question. The host and organization come from the
// broker's attestation; the dialog shows them as plain text.
func connectText(q enrollment.Question) (title, message string) {
	who, ref := q.Console+" is a verified console.", q.Console
	if q.Org != "" {
		who, ref = fmt.Sprintf("%s (verified) uses %s to manage its devices.", q.Org, q.Console), q.Org
	}
	title = fmt.Sprintf("Connect this device to %s?", q.Console)
	message = who + " If you connect, its administrators will see this device's inventory and " +
		"compliance status and can manage this device.\n\n" +
		"Connect only if you are setting up this device for " + ref + ". " +
		"If you weren't expecting this, choose Don't connect."
	return title, message
}

// discardEvents drops DLP events: before enrollment the helpers have no
// policy and send none.
type discardEvents struct{}

func (discardEvents) Emit(events.Event) {}

var _ channel.EventSink = discardEvents{}
