package enrollment

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"sentinelgo/internal/thirdparty/certificatetag"
)

// Self-service downloads (#612, sentinel-ops#1379). The console serves the
// same signed package to everyone and personalises each download without
// changing a signed byte:
//
//   - the MSI's Authenticode signature gets an unauthenticated tag (Omaha's
//     superfluous-certificate technique): JSON {"v":1,"console":"https://…",
//     "code":"…"}, possibly zero-padded;
//   - the file is named SentinelGo-<console host>_<code>.msi|pkg, the only
//     carrier for a pkg (no tag) and the MSI's fallback.
//
// Neither is covered by the signature, so neither vouches for the console:
// the agent checks only that it is https, and never moves an enrolled agent
// to another server on the strength of a tag or file name.

// tagVersion is the tag format this agent reads.
const tagVersion = 1

// maxInstallerSize bounds the package read into memory to find the tag. The
// generic MSI is about 30 MB.
const maxInstallerSize = 512 << 20

// installerNameRe matches SentinelGo-<host>_<code>.msi|pkg, with a copy
// suffix a browser may add (" (1)", "(2)"). A hostname has no "_", so the
// first one ends it.
var installerNameRe = regexp.MustCompile(`(?i)^SentinelGo-([a-z0-9.-]+)_([A-Za-z0-9~-][A-Za-z0-9._~-]*?)\s*(?:\(\d+\))?\.(?:msi|pkg)$`)

// hostLabelRe is one DNS label.
var hostLabelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// FromInstaller reads the enrollment code and console from the installer
// package at path: its signature tag (MSI), then its file name. ErrNoToken
// means it carries neither. A tag that is there but invalid (not https, an
// unknown version) is an error, not a fallback to the file name.
func FromInstaller(path string) (Source, error) {
	if strings.EqualFold(filepath.Ext(path), ".msi") {
		src, err := sourceFromTag(path)
		if err == nil || !errors.Is(err, ErrNoToken) {
			return src, err
		}
	}
	return sourceFromFileName(path)
}

// sourceFromTag reads the MSI's signature tag. An unsigned package or one
// without a tag gives ErrNoToken.
func sourceFromTag(path string) (Source, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return Source{}, err
	}
	if fi.Size() > maxInstallerSize {
		return Source{}, fmt.Errorf("%s: too large to read its signature (%d bytes)", path, fi.Size())
	}
	contents, err := os.ReadFile(path) // #nosec G304 -- the installer package being installed, named by the MSI ([OriginalDatabase])
	if err != nil {
		return Source{}, err
	}
	raw, err := certificatetag.ReadTag(contents)
	if err != nil {
		// Unsigned, not an MSI the reader understands, or no tag: the file
		// name may still carry the code.
		return Source{}, ErrNoToken
	}
	return parseTag(raw, path)
}

// parseTag decodes a tag's JSON. Taggers pad the tag with zero bytes and
// may put a marker before it, so decoding starts at the first "{".
func parseTag(raw []byte, path string) (Source, error) {
	raw = bytes.TrimRight(raw, "\x00")
	i := bytes.IndexByte(raw, '{')
	if i < 0 {
		return Source{}, ErrNoToken
	}
	var t struct {
		V       int    `json:"v"`
		Console string `json:"console"`
		Code    string `json:"code"`
	}
	if err := json.NewDecoder(bytes.NewReader(raw[i:])).Decode(&t); err != nil {
		return Source{}, fmt.Errorf("%s: the signature tag isn't valid JSON: %w", path, err)
	}
	if t.V != tagVersion {
		return Source{}, fmt.Errorf("%s: signature tag version %d; this agent reads version %d", path, t.V, tagVersion)
	}
	return validate(Source{Token: t.Code, ConsoleURL: t.Console, Via: ViaTag, Origin: "the installer's signature tag"})
}

// sourceFromFileName reads SentinelGo-<host>_<code>.msi|pkg. Any other
// name gives ErrNoToken.
func sourceFromFileName(path string) (Source, error) {
	host, code, ok := parseInstallerName(filepath.Base(path))
	if !ok {
		return Source{}, ErrNoToken
	}
	return validate(Source{Token: code, ConsoleURL: "https://" + host, Via: ViaFileName, Origin: "the installer's file name"})
}

// parseInstallerName splits an installer's file name into the console host
// and the code.
func parseInstallerName(name string) (host, code string, ok bool) {
	m := installerNameRe.FindStringSubmatch(name)
	if m == nil {
		return "", "", false
	}
	host = strings.ToLower(m[1])
	if !validHostname(host) {
		return "", "", false
	}
	return host, m[2], true
}

// validHostname accepts a DNS name with at least two labels.
func validHostname(h string) bool {
	if len(h) > 253 {
		return false
	}
	labels := strings.Split(h, ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if !hostLabelRe.MatchString(l) {
			return false
		}
	}
	return true
}

// FromCode reads an enrollment code typed into the installer's dialog
// (#613): a pasted "https://<console>#<code>", or a bare code with the
// console's address in console. The address may leave out "https://";
// http is refused. When both carry a console, they must agree.
func FromCode(code, console string) (Source, error) {
	const origin = "the enrollment code entered in the installer"
	code, console = strings.TrimSpace(code), strings.TrimSpace(console)
	if i := strings.LastIndexByte(code, '#'); i >= 0 {
		pasted := strings.TrimSpace(code[:i])
		code = strings.TrimSpace(code[i+1:])
		if pasted == "" {
			return Source{}, fmt.Errorf("%s: nothing before the \"#\"; paste the whole https://<console>#<code>", origin)
		}
		if console != "" && !sameConsole(pasted, console) {
			return Source{}, fmt.Errorf("%s: the pasted console %s and the console address %s differ", origin, pasted, console)
		}
		console = pasted
	}
	if code == "" {
		return Source{}, fmt.Errorf("%s: no code", origin)
	}
	if strings.IndexFunc(code, func(r rune) bool { return r <= ' ' || r == 0x7f }) >= 0 {
		return Source{}, fmt.Errorf("%s: a code has no spaces or control characters", origin)
	}
	if console == "" {
		return Source{}, fmt.Errorf("%s: the console's address is needed with a bare code", origin)
	}
	return validate(Source{Token: code, ConsoleURL: withScheme(console), Via: ViaCodeEntry, Origin: origin})
}

// withScheme adds "https://" to an address typed without a scheme.
func withScheme(addr string) string {
	if strings.Contains(addr, "://") {
		return addr
	}
	return "https://" + addr
}

// sameConsole reports whether two typed console addresses are the same
// console.
func sameConsole(a, b string) bool {
	na, errA := normalizeConsoleURL(withScheme(a))
	nb, errB := normalizeConsoleURL(withScheme(b))
	return errA == nil && errB == nil && strings.EqualFold(na, nb)
}
