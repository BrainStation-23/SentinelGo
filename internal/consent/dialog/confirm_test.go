package dialog

import (
	"context"
	"errors"
	"slices"
	"testing"
)

// Confirm shows Decline first (the default button) and Accept, as a
// warning, and returns the clicked label; anything else is "" (closed), and
// ErrNoAnswer when ctx closed it.
func TestConfirm(t *testing.T) {
	c := Confirmation{Title: "Connect?", Body: "B", Decline: "Don't connect", Accept: "Connect"}
	for _, tc := range []struct {
		name      string
		clicked   string
		err       error
		cancelled bool
		want      string
		wantErr   error
	}{
		{"accept", "Connect", nil, false, "Connect", nil},
		{"decline", "Don't connect", nil, false, "Don't connect", nil},
		{"closed", "", nil, false, "", nil},
		{"unknown output", "OK", nil, false, "", nil},
		{"timed out", "", nil, true, "", ErrNoAnswer},
		{"failed", "", ErrUnavailable, false, "", ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prev := confirmShow
			t.Cleanup(func() { confirmShow = prev })
			var shown Msg
			confirmShow = func(_ context.Context, m Msg) (string, error) {
				shown = m
				return tc.clicked, tc.err
			}
			ctx, cancel := context.WithCancel(context.Background())
			if tc.cancelled {
				cancel()
			}
			defer cancel()
			got, err := Confirm(ctx, c)
			if got != tc.want || !errors.Is(err, tc.wantErr) {
				t.Errorf("Confirm = %q, %v; want %q, %v", got, err, tc.want, tc.wantErr)
			}
			if !slices.Equal(shown.Buttons, []string{"Don't connect", "Connect"}) || shown.Level != LevelWarning || shown.Title != "Connect?" {
				t.Errorf("shown %+v", shown)
			}
		})
	}
}
