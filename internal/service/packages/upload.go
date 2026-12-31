package packages

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"time"

	"sentinelgo/internal/service/aitools"
)

// Per-call limits of agent_enqueue_packages: 5,000 packages and 1 MB of
// JSON. maxPartBytes leaves room for the envelope and the RPC wrapper.
const (
	maxPartPackages = 5000
	maxPartBytes    = 900 << 10
	// maxParts is the server's cap on parts in one snapshot.
	maxParts = 1000
)

// partTimeout bounds one upload call, retries included.
const partTimeout = 2 * time.Minute

// Snapshot kinds.
const (
	snapshotFull  = "full"
	snapshotDelta = "delta"
)

// Enqueuer sends one upload (Client.Enqueue).
type Enqueuer interface {
	Enqueue(ctx context.Context, u Upload) error
}

// splitParts groups items into parts within the per-call limits.
func splitParts[T any](items []T) [][]T {
	var parts [][]T
	var cur []T
	size := 0
	for _, it := range items {
		b, err := json.Marshal(it)
		if err != nil {
			continue // a struct of strings always marshals
		}
		n := len(b) + 1 // the comma
		if len(cur) > 0 && (len(cur) >= maxPartPackages || size+n > maxPartBytes) {
			parts = append(parts, cur)
			cur, size = nil, 0
		}
		cur = append(cur, it)
		size += n
	}
	if len(cur) > 0 || len(parts) == 0 {
		parts = append(parts, cur) // an empty inventory is one empty part
	}
	return parts
}

// send uploads pkgs.
func send(ctx context.Context, e Enqueuer, pkgs []Package, complete bool) (parts int, err error) {
	return sendSnapshot(ctx, pkgs, complete, func(ctx context.Context, s snapshot, part []Package) error {
		return e.Enqueue(ctx, Upload{Snapshot: s.kind, SnapshotID: s.id, Part: s.part, Parts: s.parts, Packages: part})
	})
}

// sendTools uploads MCP servers and agent skills, by the same rules (#740).
func sendTools(ctx context.Context, e ToolEnqueuer, items []aitools.Item, complete bool) (parts int, err error) {
	return sendSnapshot(ctx, items, complete, func(ctx context.Context, s snapshot, part []aitools.Item) error {
		return e.EnqueueTools(ctx, ToolUpload{Snapshot: s.kind, SnapshotID: s.id, Part: s.part, Parts: s.parts, Items: part})
	})
}

// snapshot is the envelope of one upload call.
type snapshot struct {
	kind, id    string
	part, parts int
}

// sendSnapshot uploads items. A complete inventory goes as a full snapshot, so
// the server retires what the device no longer has once every part has
// arrived. An incomplete one goes as deltas without removals: it adds and
// refreshes what was seen and retires nothing.
func sendSnapshot[T any](ctx context.Context, items []T, complete bool, enqueue func(context.Context, snapshot, []T) error) (parts int, err error) {
	chunks := splitParts(items)
	if len(chunks) > maxParts {
		chunks = chunks[:maxParts]
		complete = false
	}
	base := snapshot{kind: snapshotDelta}
	if complete {
		base.kind = snapshotFull
		base.id = rand.Text()
		if len(chunks) > 1 {
			base.parts = len(chunks)
		}
	}
	for i, chunk := range chunks {
		s := base
		if s.parts > 0 {
			s.part = i + 1
		}
		if err := sendPart(ctx, s, chunk, enqueue); err != nil {
			return i, fmt.Errorf("upload part %d of %d: %w", i+1, len(chunks), err)
		}
	}
	return len(chunks), nil
}

func sendPart[T any](ctx context.Context, s snapshot, chunk []T, enqueue func(context.Context, snapshot, []T) error) error {
	ctx, cancel := context.WithTimeout(ctx, partTimeout)
	defer cancel()
	return enqueue(ctx, s, chunk)
}
