//go:build !darwin

package security

// patchCompliance is the patch status for a number of missing security
// updates; nil means the update check failed.
func patchCompliance(missing *int) string {
	switch {
	case missing == nil:
		return stateUnknown
	case *missing > 0:
		return "Non-Compliant"
	default:
		return "Compliant"
	}
}
