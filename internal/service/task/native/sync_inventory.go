package native

import (
	"context"
	"fmt"
	"time"

	"sentinelgo/internal/config"
	"sentinelgo/internal/osinfo"
	"sentinelgo/internal/osinfo/shared"
	agentsvc "sentinelgo/internal/service/agent"
	"sentinelgo/internal/taskstore"
)

const syncInventoryTimeout = 90 * time.Second

// collectSysInfoFn and updateAgentInfoFn are the real production implementations;
// replaced in tests to avoid network calls and OS-level collection.
var collectSysInfoFn = func(cfg *config.Config) *shared.SystemInfo { return osinfo.CollectFor(cfg) }
var updateAgentInfoFn = func(ctx context.Context, cfg *config.Config, info *shared.SystemInfo) error {
	return agentsvc.NewAgentService().UpdateAgentInfo(ctx, cfg, info)
}

type syncInventoryHandler struct{}

func init() { Register(&syncInventoryHandler{}) }

func (h *syncInventoryHandler) Slugs() []string {
	return []string{"sync-inventory"}
}

func (h *syncInventoryHandler) Run(ctx context.Context, cfg *config.Config, _ taskstore.Task) (string, error) {
	// Read the hook before collecting: on timeout the collection outlives
	// Run, and must not pick up a hook swapped in afterwards. CollectBounded
	// recovers a collector panic (#677).
	collect := collectSysInfoFn
	sysInfo, err := osinfo.CollectBounded(ctx, syncInventoryTimeout, func() *shared.SystemInfo { return collect(cfg) })
	if err != nil {
		return "", fmt.Errorf("sync-inventory: %w", err)
	}

	tctx, cancel := context.WithTimeout(ctx, syncInventoryTimeout)
	defer cancel()
	if err := updateAgentInfoFn(tctx, cfg, sysInfo); err != nil {
		return "", fmt.Errorf("sync-inventory: %w", err)
	}
	return "inventory synced successfully", nil
}
