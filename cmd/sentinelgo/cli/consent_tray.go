package cli

import (
	"log"
	"os"

	"sentinelgo/internal/tray"
)

// ConsentTrayCommand is the hidden subcommand the session helper starts for
// the consent badge (#581) while command requests wait for the owner.
const ConsentTrayCommand = tray.Command

// RunConsentTray shows the badge until the helper closes its stdin. Its log
// goes to stderr, which the helper writes to its own log. On macOS it must
// run on the main thread (package main's init locks it).
func RunConsentTray() int {
	log.SetPrefix("Consent tray: ")
	if err := tray.Run(os.Stdin, os.Stdout); err != nil {
		log.Printf("%v", err)
		return 1
	}
	return 0
}
