package agentuninstall

import "errors"

// Install is how the agent on this device was installed.
type Install struct {
	Method      Method
	ProductCode string // MethodMSI
}

// ErrUnsupported: this OS has no uninstall method.
var ErrUnsupported = errors.New("agent-uninstall is not supported on this OS")
