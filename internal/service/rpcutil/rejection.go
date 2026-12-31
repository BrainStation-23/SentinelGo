package rpcutil

import (
	"errors"
	"fmt"
	"regexp"
	"time"

	"sentinelgo/internal/osinfo/shared"
	"sentinelgo/internal/supabase"
)

// rejectionCode is what a server error code looks like ("22P02", "PGRST202",
// "invalid_request"). Anything else, such as a sentence that might quote the
// payload, isn't passed on.
var rejectionCode = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

// Rejection describes the 4xx err that rpc got at t, for last_rejected_upload
// (#723): the status and the server's error code, never its message or
// anything from the payload.
func Rejection(rpc string, err error, t time.Time) *shared.RejectedUpload {
	status := supabase.StatusCode(err)
	r := &shared.RejectedUpload{At: shared.ISOTime(t), RPC: rpc, Status: status, Code: fmt.Sprintf("http_%d", status)}
	var apiErr *supabase.APIError
	if errors.As(err, &apiErr) && rejectionCode.MatchString(apiErr.Code) {
		r.Code = apiErr.Code
	}
	return r
}
