package cli

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"sentinelgo/internal/config"
	"sentinelgo/internal/enrollment"
)

// EnrollCommand is `sentinelgo enroll`: save a first-boot enrollment token
// for the agent (#358). Installers run it, e.g. the generic MSI's custom
// action with its ENROLLMENT_TOKEN and SERVER_URL properties. With
// -from-installer PATH (#612), the token is the code in the package's
// signature tag or file name (a console download), and the agent asks that
// console for its API when it enrolls.
const EnrollCommand = "enroll"

// enrollSupported is enrollment.Supported; a var so tests can run the
// command as any platform.
var enrollSupported = enrollment.Supported

// RunEnroll runs `sentinelgo enroll -token TOKEN|- -server-url URL
// -anon-key KEY [-config PATH]` or `sentinelgo enroll -from-installer PATH
// [-config PATH]` and returns the exit code. With -token -, the token is
// read from stdin, so it doesn't show in the process list.
func RunEnroll(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	fs.SetOutput(stderr)
	token := fs.String("token", "", "the single-use enrollment token, or - to read it from stdin")
	serverURL := fs.String("server-url", "", "the API URL (https)")
	anonKey := fs.String("anon-key", "", "the API's public (anon) key")
	fromInstaller := fs.String("from-installer", "", "the installer package (.msi or .pkg) whose signature tag or file name carries the enrollment code")
	cfgPath := fs.String("config", "", "config.json of the install (default: the standard path)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *fromInstaller != "" {
		if *token != "" || *serverURL != "" || *anonKey != "" {
			_, _ = fmt.Fprintln(stderr, "enroll: -from-installer takes no -token, -server-url or -anon-key")
			return 2
		}
		return enrollFromInstaller(*fromInstaller, *cfgPath, stdout, stderr)
	}
	if *token == "-" {
		line, err := bufio.NewReader(stdin).ReadString('\n')
		if err != nil && line == "" {
			_, _ = fmt.Fprintln(stderr, "enroll: no token on stdin")
			return 2
		}
		*token = strings.TrimSpace(line)
	}
	if *token == "" || *serverURL == "" || *anonKey == "" {
		_, _ = fmt.Fprintln(stderr, "usage: sentinelgo enroll -token TOKEN|- -server-url URL -anon-key KEY [-config PATH]")
		return 2
	}

	cfg, code, ok := enrollTarget(*cfgPath, "This agent is already configured; the token isn't needed and wasn't saved.", stdout, stderr)
	if !ok {
		return code
	}
	path, err := enrollment.WriteToken(cfg, *token, *serverURL, *anonKey)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "enroll: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "Saved the enrollment token to %s; the agent enrolls when its service starts.\n", path)
	return 0
}

// enrollFromInstaller saves the code in an installer package's signature
// tag or file name. Nothing is saved, and the exit code is 0, when the
// agent is already configured (a tag never moves an enrolled agent to
// another server), when the package carries no code, or when MSI
// properties already saved a token, which wins.
func enrollFromInstaller(pkg, cfgPath string, stdout, stderr io.Writer) int {
	cfg, code, ok := enrollTarget(cfgPath, "This agent is already configured; the installer's enrollment code isn't used.", stdout, stderr)
	if !ok {
		return code
	}
	src, err := enrollment.FromInstaller(pkg)
	if errors.Is(err, enrollment.ErrNoToken) {
		_, _ = fmt.Fprintln(stdout, "The installer carries no enrollment code (no signature tag, and its name isn't SentinelGo-<console>_<code>); nothing was saved.")
		return 0
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "enroll: %v\n", err)
		return 1
	}
	path, err := enrollment.WriteInstallerSource(cfg, src)
	if errors.Is(err, enrollment.ErrAdminSourceExists) {
		_, _ = fmt.Fprintln(stdout, "An enrollment token from the installer's properties is already saved; it is used instead of the installer's code.")
		return 0
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "enroll: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "Saved the enrollment code from %s to %s; the agent enrolls with %s when its service starts.\n", src.Origin, path, src.ConsoleURL)
	return 0
}

// enrollTarget loads the install's config and checks that a token is
// worth saving: ok is false, with the exit code, when the config can't be
// read (1), the agent is already configured (0, printing configured), or
// the platform has no token enrollment (1).
func enrollTarget(cfgPath, configured string, stdout, stderr io.Writer) (cfg *config.Config, code int, ok bool) {
	load := loadDefaultConfig
	if cfgPath != "" {
		load = func() (*config.Config, error) { return config.Load(cfgPath) }
	}
	cfg, err := load()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "enroll: %v\n", err)
		return nil, 1, false
	}
	if !enrollment.Needed(cfg) {
		_, _ = fmt.Fprintln(stdout, configured)
		return nil, 0, false
	}
	if !enrollSupported() {
		_, _ = fmt.Fprintf(stderr, "enroll: %v\n", enrollment.ErrUnsupportedPlatform)
		return nil, 1, false
	}
	return cfg, 0, true
}
