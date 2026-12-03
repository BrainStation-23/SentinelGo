package main

import (
	"os"
	"runtime"

	"sentinelgo/cmd/sentinelgo/cli"
)

// AppKit runs only on the process's main thread. The consent badge (#581)
// is a menu bar item, so its subcommand keeps main on that thread: locking
// in init, before main starts, pins the main goroutine to it.
func init() {
	if len(os.Args) > 1 && os.Args[1] == cli.ConsentTrayCommand {
		runtime.LockOSThread()
	}
}
