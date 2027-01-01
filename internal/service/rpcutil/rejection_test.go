package rpcutil

import (
	"fmt"
	"testing"
	"time"

	"sentinelgo/internal/osinfo/shared"
	"sentinelgo/internal/supabase"
)

func TestRejection(t *testing.T) {
	at := time.Date(2026, 12, 31, 8, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name, code, want string
	}{
		{"server code", "22P02", "22P02"},
		{"no code", "", "http_400"},
		{"a sentence instead of a code", `invalid value "secret"`, "http_400"},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := fmt.Errorf("%w (HTTP 400): %w", ErrPayloadDropped,
				&supabase.APIError{Status: 400, Code: c.code, Message: `bad value "secret"`, Body: "secret"})
			want := shared.RejectedUpload{At: "2026-12-31T08:00:00Z", RPC: "agent_enqueue_inventory", Status: 400, Code: c.want}
			if got := Rejection("agent_enqueue_inventory", err, at); *got != want {
				t.Errorf("got %+v, want %+v", *got, want)
			}
		})
	}
}
