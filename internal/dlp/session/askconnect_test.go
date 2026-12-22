package session

import (
	"context"
	"errors"
	"testing"
	"time"

	"sentinelgo/internal/dlp/ipc"
)

// AskConnect reaches every helper with the question and comes back with the
// first choice (#631). A dialog closed without a choice, one that failed and
// a helper that can't ask are no choice: the service asks again later.
func TestAskConnect(t *testing.T) {
	want := ipc.AskConnect{Title: "Connect this device to console.acme.com?", Message: "M"}
	for _, tc := range []struct {
		name    string
		ask     func(context.Context, ipc.AskConnect) (string, error)
		want    string
		wantErr error
	}{
		{"connect", func(_ context.Context, a ipc.AskConnect) (string, error) {
			if a.Title != want.Title || a.Message != want.Message {
				return ipc.ConnectNo, nil
			}
			return ipc.ConnectYes, nil
		}, ipc.ConnectYes, nil},
		{"decline", func(context.Context, ipc.AskConnect) (string, error) { return ipc.ConnectNo, nil }, ipc.ConnectNo, nil},
		{"closed", func(context.Context, ipc.AskConnect) (string, error) { return "", nil }, "", ErrNoConnectAnswer},
		{"unknown choice", func(context.Context, ipc.AskConnect) (string, error) { return "maybe", nil }, "", ErrNoConnectAnswer},
		{"dialog failed", func(context.Context, ipc.AskConnect) (string, error) {
			return ipc.ConnectYes, errors.New("osascript: exit status 1")
		}, "", ErrNoConnectAnswer},
		{"can't ask", nil, "", ErrNoConnectAnswer},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr := testAddress(t)
			hub := NewHub(addr, &recordingSink{})
			hub.Apply(context.Background(), nil)
			t.Cleanup(hub.Stop)
			startHelperWith(t, HelperOptions{Addr: addr, AskConnect: tc.ask})
			eventually(t, "the helper to connect", func() bool { return connectedHelpers(hub) == 1 })

			got, err := hub.AskConnect(context.Background(), want)
			if got != tc.want || !errors.Is(err, tc.wantErr) {
				t.Errorf("AskConnect = %q, %v; want %q, %v", got, err, tc.want, tc.wantErr)
			}
		})
	}

	t.Run("no helper", func(t *testing.T) {
		hub := NewHub(testAddress(t), &recordingSink{})
		if _, err := hub.AskConnect(context.Background(), want); !errors.Is(err, ErrNoHelper) {
			t.Errorf("no helper: %v", err)
		}
	})

	t.Run("nobody answers in time", func(t *testing.T) {
		addr := testAddress(t)
		hub := NewHub(addr, &recordingSink{})
		hub.Apply(context.Background(), nil)
		t.Cleanup(hub.Stop)
		startHelperWith(t, HelperOptions{Addr: addr, AskConnect: func(ctx context.Context, _ ipc.AskConnect) (string, error) {
			<-ctx.Done()
			return "", nil
		}})
		eventually(t, "the helper to connect", func() bool { return connectedHelpers(hub) == 1 })
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		if got, err := hub.AskConnect(ctx, want); got != "" || !errors.Is(err, ErrNoConnectAnswer) {
			t.Errorf("AskConnect = %q, %v; want ErrNoConnectAnswer", got, err)
		}
	})
}
