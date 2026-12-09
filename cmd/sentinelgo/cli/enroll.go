package cli

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"sentinelgo/internal/config"
	"sentinelgo/internal/enrollment"
)

// EnrollCommand is `sentinelgo enroll`: save a first-boot enrollment token
// for the agent (#358). Installers run it, e.g. the generic MSI's custom
// action with its ENROLLMENT_TOKEN and SERVER_URL properties. With
// -from-installer PATH (#612), the token is the code in the package's
// signature tag or file name (a console download), and the agent asks that
// console for its API when it enrolls. With -code (#613), it is a code
// typed into the MSI's dialog, with its console in the pasted
// https://<console>#<code> or in -console. The Linux packages (#627) run
// -token with -console or -server-url and -anon-key from their environment.
// With -from-file (#639), the token is in a file next to an install script
// (a console download), in enrollment.json's JSON.
const EnrollCommand = "enroll"

// enrollFlags are `sentinelgo enroll`'s flags.
type enrollFlags struct {
	token, serverURL, anonKey, fromInstaller, fromFile, code, console, cfgPath string
}

// RunEnroll runs `sentinelgo enroll -token TOKEN|- (-server-url URL
// -anon-key KEY | -console URL) [-config PATH]`, `sentinelgo enroll
// -from-installer PATH [-config PATH]` or `sentinelgo enroll -code CODE|-
// [-console URL] [-config PATH]` or `sentinelgo enroll -from-file PATH
// [-config PATH]` and returns the exit code. With -token -
// or -code -, the secret is read from stdin, so it doesn't show in the
// process list.
func RunEnroll(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var f enrollFlags
	fs.StringVar(&f.token, "token", "", "the single-use enrollment token, or - to read it from stdin")
	fs.StringVar(&f.serverURL, "server-url", "", "the API URL (https)")
	fs.StringVar(&f.anonKey, "anon-key", "", "the API's public (anon) key")
	fs.StringVar(&f.fromInstaller, "from-installer", "", "the installer package (.msi or .pkg) whose signature tag or file name carries the enrollment code")
	fs.StringVar(&f.fromFile, "from-file", "", "a token file in enrollment.json's format (enrollment_token, and server_url and anon_key or console_url), as an install script finds it next to itself")
	fs.StringVar(&f.code, "code", "", "an enrollment code from the console: https://<console>#<code>, or a bare code with -console; - to read it from stdin")
	fs.StringVar(&f.console, "console", "", "the console's address, for a bare -code or a -token without -server-url")
	fs.StringVar(&f.cfgPath, "config", "", "config.json of the install (default: the standard path)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	switch {
	case f.fromFile != "":
		if f.token != "" || f.serverURL != "" || f.anonKey != "" || f.fromInstaller != "" || f.code != "" || f.console != "" {
			_, _ = fmt.Fprintln(stderr, "enroll: -from-file takes only -config")
			return 2
		}
		return enrollFromFile(f.fromFile, f.cfgPath, stdout, stderr)
	case f.code != "" || (f.console != "" && f.token == ""):
		return enrollWithCode(f, stdin, stdout, stderr)
	case f.fromInstaller != "":
		if f.token != "" || f.serverURL != "" || f.anonKey != "" || f.console != "" {
			_, _ = fmt.Fprintln(stderr, "enroll: -from-installer takes no -token, -server-url, -anon-key or -console")
			return 2
		}
		return enrollFromInstaller(f.fromInstaller, f.cfgPath, stdout, stderr)
	}
	return enrollWithToken(f, stdin, stdout, stderr)
}

// enrollWithCode checks -code's flags and saves the code.
func enrollWithCode(f enrollFlags, stdin io.Reader, stdout, stderr io.Writer) int {
	if f.token != "" || f.serverURL != "" || f.anonKey != "" || f.fromInstaller != "" {
		_, _ = fmt.Fprintln(stderr, "enroll: -code takes no -token, -server-url, -anon-key or -from-installer")
		return 2
	}
	if f.code == "-" {
		c, ok := readStdinLine(stdin, stderr, "code")
		if !ok {
			return 2
		}
		f.code = c
	}
	if f.code == "" {
		_, _ = fmt.Fprintln(stderr, "usage: sentinelgo enroll -code CODE|- [-console URL] [-config PATH]")
		return 2
	}
	return enrollFromCode(f.code, f.console, f.cfgPath, stdout, stderr)
}

// enrollWithToken saves an admin's token (MSI properties, a Linux
// package's environment, #627), with the API URL and key or the console
// to discover them from. It ranks above every installer code.
func enrollWithToken(f enrollFlags, stdin io.Reader, stdout, stderr io.Writer) int {
	if f.token == "-" {
		t, ok := readStdinLine(stdin, stderr, "token")
		if !ok {
			return 2
		}
		f.token = t
	}
	withAPI := f.serverURL != "" && f.anonKey != ""
	if f.token == "" || (f.console == "") != withAPI {
		_, _ = fmt.Fprintln(stderr, "usage: sentinelgo enroll -token TOKEN|- (-server-url URL -anon-key KEY | -console URL) [-config PATH]")
		return 2
	}
	if f.console != "" && (f.serverURL != "" || f.anonKey != "") {
		_, _ = fmt.Fprintln(stderr, "enroll: -console takes no -server-url or -anon-key")
		return 2
	}

	cfg, exit, ok := enrollTarget(f.cfgPath, "This agent is already configured; the token isn't needed and wasn't saved.", stdout, stderr)
	if !ok {
		return exit
	}
	path, err := enrollment.WriteToken(cfg, f.token, f.serverURL, f.anonKey, f.console)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "enroll: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "Saved the enrollment token to %s; the agent enrolls when its service starts.\n", path)
	return 0
}

// maxTokenArg caps a -from-file token file; it is a few hundred bytes.
const maxTokenArg = 64 << 10

// enrollFromFile saves the token in a file an install script found next to
// itself (#639), such as a console download's. It ranks as an admin's
// token, like -token: whoever runs the install as an administrator vouches
// for the file. The file is only read; the script deletes it, and the
// token is never printed.
//
// Whether the agent needs a token is checked first: on a reinstall of a
// configured agent a stale or hand-edited file is ignored rather than
// failing the install script after it stopped the service (#623 review).
func enrollFromFile(path, cfgPath string, stdout, stderr io.Writer) int {
	cfg, exit, ok := enrollTarget(cfgPath, "This agent is already configured; the token isn't needed and wasn't saved.", stdout, stderr)
	if !ok {
		return exit
	}
	b, err := readTokenArg(path)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "enroll: %v\n", err)
		return 1
	}
	src, err := enrollment.ParseTokenFile(b, enrollment.ViaProperties, path)
	if errors.Is(err, enrollment.ErrNoToken) {
		_, _ = fmt.Fprintf(stderr, "enroll: %s has no enrollment_token\n", path)
		return 1
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "enroll: %v\n", err)
		return 1
	}
	saved, err := enrollment.WriteToken(cfg, src.Token, src.ServerURL, src.AnonKey, src.ConsoleURL)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "enroll: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "Saved the enrollment token from %s to %s; the agent enrolls when its service starts.\n", path, saved)
	return 0
}

// readTokenArg reads a -from-file token file: a regular file of at most
// maxTokenArg bytes.
func readTokenArg(path string) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- a path the administrator gives
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s isn't a regular file", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxTokenArg+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxTokenArg {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, maxTokenArg)
	}
	return b, nil
}

// readStdinLine reads one line from stdin: a secret kept off the command
// line.
func readStdinLine(stdin io.Reader, stderr io.Writer, what string) (string, bool) {
	line, err := bufio.NewReader(stdin).ReadString('\n')
	if err != nil && line == "" {
		_, _ = fmt.Fprintf(stderr, "enroll: no %s on stdin\n", what)
		return "", false
	}
	return strings.TrimSpace(line), true
}

// enrollFromCode saves a code typed into the installer's dialog (#613),
// ranked with the installer's tag and file name: it never replaces a token
// saved from MSI properties, and an admin's managed settings win over it.
// A code that isn't valid (no console, an http console) fails, so the
// install stops and can be run again.
func enrollFromCode(code, console, cfgPath string, stdout, stderr io.Writer) int {
	cfg, ok := installerEnrollTarget(cfgPath, "This agent is already configured; the enrollment code isn't used.", stdout, stderr)
	if !ok {
		return 0
	}
	src, err := enrollment.FromCode(code, console)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "enroll: %v\n", err)
		return 1
	}
	return saveInstallerSource(cfg, src, stdout, stderr)
}

// enrollFromInstaller saves the code in an installer package's signature
// tag or file name. Nothing is saved, and the exit code is 0, when the
// agent is already configured (a tag never moves an enrolled agent to
// another server), when the package carries no code, or when MSI
// properties already saved a token, which wins.
func enrollFromInstaller(pkg, cfgPath string, stdout, stderr io.Writer) int {
	cfg, ok := installerEnrollTarget(cfgPath, "This agent is already configured; the installer's enrollment code isn't used.", stdout, stderr)
	if !ok {
		return 0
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
	return saveInstallerSource(cfg, src, stdout, stderr)
}

// saveInstallerSource saves a code from the installer (its tag or file
// name, or one typed into it). It never prints the code.
func saveInstallerSource(cfg *config.Config, src enrollment.Source, stdout, stderr io.Writer) int {
	path, err := enrollment.WriteInstallerSource(cfg, src)
	if errors.Is(err, enrollment.ErrAdminSourceExists) {
		_, _ = fmt.Fprintln(stdout, "An enrollment token from the installer's properties is already saved; it is used instead of the installer's code.")
		return 0
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "enroll: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "Saved the enrollment code for %s from %s to %s. The agent uses it when its service starts if a broker it trusts has verified that console, unless MSI properties, a policy key or managed preferences supply a token, which win.\n", src.ConsoleURL, src.Origin, path)
	return 0
}

// installerEnrollTarget is enrollTarget for a code from the installer (its
// tag, file name or dialog), which an upgrade or a reinstall runs too: a
// config.json that is there but can't be read counts as configured (exit
// 0), because a code never replaces a config, and the installer must not
// fail, and an MSI upgrade roll back, over a code it wouldn't use (#623
// review).
func installerEnrollTarget(cfgPath, configured string, stdout, stderr io.Writer) (*config.Config, bool) {
	cfg, code, ok := enrollTarget(cfgPath, configured, stdout, stderr)
	if !ok && code != 0 {
		_, _ = fmt.Fprintln(stdout, "The agent's config can't be read, so it is left as it is; the installer's enrollment code isn't used.")
	}
	return cfg, ok
}

// enrollTarget loads the install's config and checks that a token is
// worth saving: ok is false, with the exit code, when the config can't be
// read (1) or the agent is already configured (0, printing configured).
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
	return cfg, 0, true
}
