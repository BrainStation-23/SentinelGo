package service

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"sentinelgo/internal/config"
	"sentinelgo/internal/dlp/channel"
	"sentinelgo/internal/dlp/ipc"
	"sentinelgo/internal/dlp/policy"
	"sentinelgo/internal/dlp/session"
	"sentinelgo/internal/enrollment"
)

// connectSessions is a session.Service whose helpers answer the
// first-connect question: noHelper times ErrNoHelper (helpers starting),
// then answer.
type connectSessions struct {
	session.Service // nil: only the methods below are used

	mu       sync.Mutex
	noHelper int
	answer   string
	err      error
	asked    []ipc.AskConnect
	applied  int
	stopped  int
}

func (c *connectSessions) Apply(context.Context, *policy.Compiled) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.applied++
}

func (c *connectSessions) Stop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stopped++
}

func (c *connectSessions) AskConnect(_ context.Context, a ipc.AskConnect) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.noHelper > 0 {
		c.noHelper--
		return "", session.ErrNoHelper
	}
	c.asked = append(c.asked, a)
	return c.answer, c.err
}

func stubConnectSessions(t *testing.T, s *connectSessions) *int {
	t.Helper()
	created := 0
	prevNew, prevWait, prevPoll := newConnectSessions, helperWait, helperPoll
	newConnectSessions = func(channel.EventSink) session.Service { created++; return s }
	helperWait, helperPoll = time.Second, time.Millisecond
	t.Cleanup(func() { newConnectSessions, helperWait, helperPoll = prevNew, prevWait, prevPoll })
	return &created
}

var acme = enrollment.Question{Console: "console.acme.com", Org: "Acme Ltd"}

// The question waits for a helper to connect, then returns the user's
// choice; the helpers start once and are kept until stop.
func TestFirstConnect_Answers(t *testing.T) {
	for _, tc := range []struct {
		answer string
		want   bool
	}{{ipc.ConnectYes, true}, {ipc.ConnectNo, false}} {
		t.Run(tc.answer, func(t *testing.T) {
			s := &connectSessions{noHelper: 2, answer: tc.answer}
			created := stubConnectSessions(t, s)
			f := newFirstConnect(context.Background())

			got, err := f.confirm(context.Background(), acme)
			if err != nil || got != tc.want {
				t.Fatalf("confirm = %v, %v; want %v", got, err, tc.want)
			}
			if _, err := f.confirm(context.Background(), acme); err != nil {
				t.Fatal(err)
			}
			if *created != 1 || s.applied != 1 {
				t.Errorf("helpers started %d times, applied %d; want once", *created, s.applied)
			}
			if len(s.asked) != 2 || !strings.Contains(s.asked[0].Title, "console.acme.com") || !strings.Contains(s.asked[0].Message, "Acme Ltd") {
				t.Errorf("asked %+v", s.asked)
			}
			f.stop()
			f.stop()
			if s.stopped != 1 {
				t.Errorf("stopped %d times, want once", s.stopped)
			}
		})
	}
}

// No answer is an error, so the enrollment asks again later: no helper
// before helperWait (no one signed in), or no choice in the dialog.
func TestFirstConnect_NoAnswer(t *testing.T) {
	t.Run("no one signed in", func(t *testing.T) {
		s := &connectSessions{noHelper: 1 << 30}
		stubConnectSessions(t, s)
		helperWait = 20 * time.Millisecond
		f := newFirstConnect(context.Background())
		if got, err := f.confirm(context.Background(), acme); got || err == nil || !strings.Contains(err.Error(), "signed in") {
			t.Errorf("confirm = %v, %v; want no one signed in", got, err)
		}
	})
	t.Run("no choice", func(t *testing.T) {
		s := &connectSessions{err: session.ErrNoConnectAnswer}
		stubConnectSessions(t, s)
		f := newFirstConnect(context.Background())
		if got, err := f.confirm(context.Background(), acme); got || !errors.Is(err, session.ErrNoConnectAnswer) {
			t.Errorf("confirm = %v, %v", got, err)
		}
	})
	t.Run("service stopping", func(t *testing.T) {
		s := &connectSessions{noHelper: 1 << 30}
		stubConnectSessions(t, s)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		f := newFirstConnect(ctx)
		if got, err := f.confirm(ctx, acme); got || !errors.Is(err, context.Canceled) {
			t.Errorf("confirm = %v, %v", got, err)
		}
	})
}

// stop before any question starts nothing.
func TestFirstConnect_StopUnused(t *testing.T) {
	created := stubConnectSessions(t, &connectSessions{})
	newFirstConnect(context.Background()).stop()
	if *created != 0 {
		t.Errorf("helpers started without a question")
	}
}

// The question names the console and the verified organization, or says
// the console is verified when the attestation names none.
func TestConnectText(t *testing.T) {
	title, msg := connectText(acme)
	if title != "Connect this device to console.acme.com?" {
		t.Errorf("title %q", title)
	}
	for _, want := range []string{"Acme Ltd (verified) uses console.acme.com", "setting up this device for Acme Ltd", "Don't connect"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message lacks %q:\n%s", want, msg)
		}
	}
	_, msg = connectText(enrollment.Question{Console: "console.acme.com"})
	if !strings.Contains(msg, "console.acme.com is a verified console.") || !strings.Contains(msg, "for console.acme.com.") {
		t.Errorf("without an organization:\n%s", msg)
	}
}

// Start's own attempt never asks the first-connect question (#631), so it
// returns promptly; a code that needs it goes to the background, which asks
// at once instead of waiting for the first retry.
func TestProgramStart_EnrollAsksFirstConnect(t *testing.T) {
	_, cfg := useTempLock(t)
	tokenMayArriveLater = false // even where no token can arrive later
	enrollRetry = func(int) time.Duration { return time.Hour }
	var mu sync.Mutex
	var confirms []bool
	asked := make(chan struct{})
	enroll = func(_ context.Context, _ *config.Config, _ enrollment.Identity, c enrollment.Confirm) error {
		mu.Lock()
		defer mu.Unlock()
		confirms = append(confirms, c != nil)
		if c != nil && len(confirms) == 2 {
			close(asked)
		}
		return enrollment.ErrNotConfirmed
	}
	p := NewProgram(cfg)
	if err := p.Start(nil); err != nil {
		t.Fatal(err)
	}
	select {
	case <-asked:
	case <-time.After(5 * time.Second):
		t.Error("the background attempt didn't ask at once")
	}
	if err := p.Stop(nil); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(confirms) < 2 || confirms[0] || !confirms[1] {
		t.Errorf("confirm passed per attempt = %v, want [false true]", confirms)
	}
}
