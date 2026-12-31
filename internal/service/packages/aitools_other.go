//go:build !windows && !darwin

package packages

// appData is where desktop apps keep their settings, relative to a home.
const appData = ".config"

// storeClaude: only Windows has a store build of Claude Desktop.
const storeClaude = ""
