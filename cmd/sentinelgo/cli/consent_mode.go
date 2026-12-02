package cli

import (
	"fmt"
	"io"

	"sentinelgo/internal/consent"
)

// isElevated reports whether this process runs as root or an elevated
// Administrator; a var so tests can run the command either way.
var isElevated = processElevated

// HandleConsentMode runs `sentinelgo -consent-mode owner|custodian` (#581):
// it pins who gives the device-side consent for commands. Only root or an
// elevated Administrator may change it, and nothing the server sends does.
// Installers run it for CONSENT_MODE=custodian. It returns the exit code.
func HandleConsentMode(configPath, value string, stdout, stderr io.Writer) int {
	m, err := consent.ParseMode(value)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "consent-mode: %v\n", err)
		return 2
	}
	if !isElevated() {
		_, _ = fmt.Fprintln(stderr, "consent-mode: run this as root or from an elevated Administrator prompt")
		return 1
	}
	path := consent.ModePath(configPath)
	if err := consent.SaveMode(path, m); err != nil {
		_, _ = fmt.Fprintf(stderr, "consent-mode: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "Consent mode set to %s (%s). The agent picks it up without a restart.\n", m, path)
	return 0
}
