package packages

// appData is where desktop apps keep their settings, relative to a home.
const appData = "AppData/Roaming"

// storeClaude is the config of a Claude Desktop installed as an MSIX package,
// whose %APPDATA% is redirected into the package's own folder.
const storeClaude = "AppData/Local/Packages/Claude_*/LocalCache/Roaming/Claude/claude_desktop_config.json"
